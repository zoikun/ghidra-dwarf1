/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.github.rafalh.ghidra.dwarfone;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.bin.format.dwarf.sectionprovider.BaseSectionProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Analyzer of DWARF1 debug information.
 */
public final class DWARF1Analyzer extends AbstractAnalyzer {

	private static final String OPTION_MWCC_EXTENSIONS = "Import MWCC extensions";
	private static final boolean DEFAULT_MWCC_EXTENSIONS = true;

	public DWARF1Analyzer() {
		super("DWARF1", "Parse and import DWARF1 debug information data. Supports MWCC extensions.", AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(false);
		setSupportsOneTimeAnalysis();
	}

	@Override
	public boolean canAnalyze(Program program) {
		try (var sectionProvider = BaseSectionProvider.createSectionProviderFor(program, TaskMonitor.DUMMY)) {
			return sectionProvider.hasSection(DWARF1SectionNames.DEBUG);
		}
	}

	@Override
	public void registerOptions(Options options, Program program) {
		options.registerOption(OPTION_MWCC_EXTENSIONS, DEFAULT_MWCC_EXTENSIONS, null,
			"Import MWCC-specific types, variable locations, and PS2 source line information.");
	}
	
	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {

		boolean mwccExtensions = program.getOptions(Program.ANALYSIS_PROPERTIES)
				.getOptions(getName()).getBoolean(OPTION_MWCC_EXTENSIONS, DEFAULT_MWCC_EXTENSIONS);
		var programAnalyzer = new DWARF1ProgramAnalyzer(program, set, monitor, log, mwccExtensions);
		return programAnalyzer.process();
	}
}
