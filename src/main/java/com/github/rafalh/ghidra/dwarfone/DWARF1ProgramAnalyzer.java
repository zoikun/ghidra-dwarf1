package com.github.rafalh.ghidra.dwarfone;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Deque;

import com.github.rafalh.ghidra.dwarfone.model.AttributeName;
import com.github.rafalh.ghidra.dwarfone.model.DebugInfoEntry;
import com.github.rafalh.ghidra.dwarfone.model.RefAttributeValue;
import com.github.rafalh.ghidra.dwarfone.model.Tag;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.format.dwarf.sectionprovider.BaseSectionProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class DWARF1ProgramAnalyzer {
    private final Program program;
    private final TaskMonitor monitor;
    private final MessageLog log;
    private final DWARF1Program dwarfProgram;
    private final DWARF1TypeManager dwarfTypeManager;
    private final DWARF1TypeExtractor typeExtractor;
    private final DWARF1TypeImporter dwarfTypeImporter;
    private final DWARF1FunctionImporter dwarfFunctionImporter;
    private final DWARF1VariableImporter dwarfVariableImporter;

    public DWARF1ProgramAnalyzer(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log,
            boolean mwccExtensions) {
        this.program = program;
        this.monitor = monitor;
        this.log = log;
        dwarfProgram = new DWARF1Program(program, set, mwccExtensions);
        dwarfTypeManager = new DWARF1TypeManager(dwarfProgram, log);
        typeExtractor = new DWARF1TypeExtractor(dwarfProgram, log, dwarfTypeManager);
        dwarfTypeImporter = new DWARF1TypeImporter(dwarfProgram, log, dwarfTypeManager, typeExtractor);
        dwarfFunctionImporter = new DWARF1FunctionImporter(dwarfProgram, log, dwarfTypeManager, typeExtractor, monitor);
        dwarfVariableImporter = new DWARF1VariableImporter(dwarfProgram, log, typeExtractor, monitor);
        dwarfTypeManager.setTypeImporter(dwarfTypeImporter); 
    }

    public boolean process() throws CancelledException {
        try (dwarfFunctionImporter;
                var sectionProvider = BaseSectionProvider.createSectionProviderFor(program, monitor)) {
            var debug = sectionProvider.getSectionAsByteProvider(DWARF1SectionNames.DEBUG, monitor);
            if (debug == null) {
                log.appendMsg("No DWARF1 debug section found.");
                return false;
            }
            ByteProvider line = dwarfProgram.importsMwccExtensions()
                    ? sectionProvider.getSectionAsByteProvider(DWARF1SectionNames.LINE, monitor) : null;
            processDebugSection(debug, line);
            return true;
        } catch (IOException e) {
            log.appendException(e);
            return false;
        }
    }

    private boolean isLittleEndian() {
        return !program.getLanguage().isBigEndian();
    }

    private void processDebugSection(ByteProvider bp, ByteProvider lineBp) throws IOException, CancelledException {
        BinaryReader br = new BinaryReader(bp, isLittleEndian());
        
        Deque<Scope> scopes = new ArrayDeque<>();
        List<DebugInfoEntry> topLevelDies = new ArrayList<>();
        long sectionEnd = bp.length();

        monitor.initialize(sectionEnd, "Parsing DWARF1 debug section...");
        while (br.getPointerIndex() < sectionEnd) {
            monitor.checkCancelled();
            long offset = br.getPointerIndex();
            monitor.setProgress(offset);

            while (!scopes.isEmpty() && offset >= scopes.peek().end()) {
                scopes.pop();
            }
            Scope scope = scopes.peek();
            long scopeEnd = scope == null ? sectionEnd : scope.end();
            DebugInfoEntry parent = scope == null ? null : scope.owner();
            DebugInfoEntry die = new DebugInfoEntry(br, parent, scopeEnd, dwarfProgram.importsMwccExtensions());
            if (die.getTag() == Tag.NULL || die.getTag() == Tag.PADDING) {
                continue;
            }

            long nextOffset = br.getPointerIndex();
            long sibling = die.<RefAttributeValue>getAttribute(AttributeName.SIBLING)
                    .map(RefAttributeValue::get).orElse(nextOffset);
            // The final compilation unit may point beyond the end of the section.
            if (scope == null && die.getTag() == Tag.COMPILE_UNIT) {
                sibling = Math.min(sibling, sectionEnd);
            }
            if (sibling < nextOffset || sibling > scopeEnd) {
                throw new IOException("Invalid AT_sibling at DIE 0x" + Long.toHexString(offset));
            }
            if (sibling > nextOffset) {
                scopes.push(new Scope(die, sibling));
            }
            dwarfProgram.addEntry(die);
            if (parent == null) {
                topLevelDies.add(die);
            }
        }

        monitor.initialize(topLevelDies.size(), "Importing DWARF1 debug information...");
        for (DebugInfoEntry die : topLevelDies) {
            processTopLevelDebugInfoEntry(die);
            monitor.incrementProgress(1);
        }

        dwarfVariableImporter.processDeferredVariables();

        if (lineBp != null) {
            processLineSection(topLevelDies, lineBp);
        }
    }

    private record Scope(DebugInfoEntry owner, long end) {}

    private void processLineSection(List<DebugInfoEntry> topLevelDies, ByteProvider lineBp)
            throws CancelledException {
        monitor.setMessage("Processing DWARF1 .line section...");
        var lineImporter = new DWARF1LineInfoImporter(dwarfProgram, log, monitor);
        for (DebugInfoEntry die : topLevelDies) {
            monitor.checkCancelled();
            if (die.getTag() == Tag.COMPILE_UNIT) {
                try {
                    lineImporter.processCompileUnit(die, lineBp);
                } catch (IOException e) {
                    log.appendMsg("[DWARF1 .line] Error processing compile unit at 0x" +
                            Long.toHexString(die.getRef()) + ": " + e.getMessage());
                }
            }
        }
    }

    /**
     * Processes a DebugInfoEntry, dispatching to appropriate importers or
     * recursively processing its children if it's a structural tag like
     * COMPILATION_UNIT. This method is called for top-level DIEs and
     * then recursively for their children until a specialized importer
     * takes over (e.g., DWARF1FunctionImporter for SUBROUTINEs).
     * * @param die The DebugInfoEntry to process.
     */
    private void processTopLevelDebugInfoEntry(DebugInfoEntry die) throws CancelledException {
        monitor.checkCancelled();
        try {
            switch (die.getTag()) {
                case COMPILE_UNIT:
                    for (DebugInfoEntry childDie : die.getChildren()) {
                        processTopLevelDebugInfoEntry(childDie); 
                    }
                    break;
                case GLOBAL_VARIABLE:
                    // Pass 'false' for isDeferredPass in the first call
                    dwarfVariableImporter.processVariable(die, false); 
                    break;
                case LOCAL_VARIABLE:
                    // This case is for LOCAL_VARIABLEs that are direct children of a COMPILATION_UNIT.
                    // (i.e., file-scope static variables). Function-local LOCAL_VARIABLEs are handled
                    // by DWARF1FunctionImporter.
                    if (die.getParent() == null || die.getParent().getTag() == Tag.COMPILE_UNIT) {
                        dwarfVariableImporter.processVariable(die, false);
                    }
                    break;
                case GLOBAL_SUBROUTINE:
                case SUBROUTINE:
                    dwarfFunctionImporter.processSubroutine(die); // Function importer handles its own subtree recursively
                    break;
                case CLASS_TYPE:
                case STRUCTURE_TYPE:
                case UNION_TYPE:
                case ENUMERATION_TYPE:
                case TYPEDEF:
                    dwarfTypeManager.getUserDataType(die.getRef());
                    break;
                case INLINED_SUBROUTINE:
                case LEXICAL_BLOCK:
                case FORMAL_PARAMETER: 
                    log.appendMsg("WARNING: Encountered unexpected DWARF DIE with tag " + die.getTag() + " at 0x" + Long.toHexString(die.getRef()) + " at top-level or as direct child of CU. Skipping.");
                    break;
                default:
                    break;
            }
        } catch (RuntimeException e) {
            log.appendException(e);
            log.appendMsg("ERROR: Failed to process debug info entry " + die.getTag() + " at 0x" + Long.toHexString(die.getRef()) + ": " + e.getMessage());
        }
    }
}
