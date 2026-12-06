package com.github.rafalh.ghidra.dwarfone.model;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProviderWrapper;

public final class DebugInfoEntry {
    
    private final long ref;
    private final Tag tag;
    private final Map<AttributeName, AttributeValue> attributes = new HashMap<>();
    private final Map<Integer, AttributeValue> userAttributes = new HashMap<>();
    private final DebugInfoEntry parent;
    private final List<DebugInfoEntry> children = new ArrayList<>();

    public DebugInfoEntry(BinaryReader reader, DebugInfoEntry parent, long scopeEnd,
            boolean mwccExtensions) throws IOException {
        ref = reader.getPointerIndex();
        this.parent = parent;
        long remaining = scopeEnd - ref;
        long length = remaining >= Integer.BYTES ? reader.readUnsignedInt(ref) : 0;
        if (length == 0) {
            // DWARF 1.1 permits short all-zero terminators at scope boundaries.
            if (remaining > 7) {
                throw new IOException("Null entry outside a scope boundary at 0x" + Long.toHexString(ref));
            }
            for (long offset = ref; offset < scopeEnd; offset++) {
                if (reader.readByte(offset) != 0) {
                    throw new IOException("Invalid null entry at 0x" + Long.toHexString(ref));
                }
            }
            tag = Tag.NULL;
            reader.setPointerIndex(scopeEnd);
            return;
        }
        if (length < Integer.BYTES || length > remaining) {
            throw new IOException("Invalid DIE length " + length + " at 0x" + Long.toHexString(ref));
        }
        reader.setPointerIndex(ref + length);
        if (length < 8) {
            tag = Tag.NULL;
            return;
        }

        BinaryReader entry = new BinaryReader(
                new ByteProviderWrapper(reader.getByteProvider(), ref, length), reader.isLittleEndian());
        entry.setPointerIndex(Integer.BYTES);
        try {
            Tag decodedTag = Tag.decode(entry.readNextUnsignedShort());
            tag = !mwccExtensions && decodedTag == Tag.OVERLAY_BRANCH ? Tag.USER : decodedTag;
            if (tag == Tag.PADDING) {
                return;
            }
            while (entry.getPointerIndex() < length) {
                Map.Entry<Integer, AttributeValue> at = AttributeUtils.readAttribute(entry);
                AttributeName attributeName = AttributeName.decode(at.getKey());
                if (!mwccExtensions && attributeName.isMwccExtension()) {
                    continue;
                }
                if (attributeName == AttributeName.SIBLING &&
                    !(at.getValue() instanceof RefAttributeValue)) {
                    throw new IOException("AT_sibling must use FORM_REF");
                }
                if (attributeName == AttributeName.USER) {
                    userAttributes.put(at.getKey(), at.getValue());
                } else {
                    attributes.put(attributeName, at.getValue());
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            throw new IOException("Invalid DIE at 0x" + Long.toHexString(ref), e);
        }
        if (parent != null) {
            parent.children.add(this);
        }
    }

    @Override
    public String toString() {
        return Long.toHexString(ref) + ":" + Objects.toString(tag) + attributes.toString();
    }
    
    public long getRef() {
        return ref;
    }
    
    public Tag getTag() {
        return tag;
    }
    
    @SuppressWarnings("unchecked")
    public <T extends AttributeValue> Optional<T> getAttribute(AttributeName name) {
        return Optional.ofNullable((T) attributes.get(name));
    }
    
    @SuppressWarnings("unchecked")
    public <T extends AttributeValue> Optional<T> getAttribute(int name) {
        return Optional.ofNullable(
                Optional.ofNullable((T) attributes.get(AttributeName.decode(name)))
                .orElseGet(() -> (T) userAttributes.get(name)));
    }
    
    public DebugInfoEntry getParent() {
        return parent;
    }
    
    public List<DebugInfoEntry> getChildren() {
        return children;
    }
}
