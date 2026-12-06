package com.github.rafalh.ghidra.dwarfone;

import java.io.IOException;
import java.util.Optional;

import com.github.rafalh.ghidra.dwarfone.model.AddrAttributeValue;
import com.github.rafalh.ghidra.dwarfone.model.AttributeName;
import com.github.rafalh.ghidra.dwarfone.model.BlockAttributeValue;
import com.github.rafalh.ghidra.dwarfone.model.ConstAttributeValue;
import com.github.rafalh.ghidra.dwarfone.model.DebugInfoEntry;
import com.github.rafalh.ghidra.dwarfone.model.LocationDescription;
import com.github.rafalh.ghidra.dwarfone.model.RefAttributeValue;
import com.github.rafalh.ghidra.dwarfone.model.StringAttributeValue;

import ghidra.app.util.bin.ByteArrayProvider;

public class DWARF1ImportUtils {
	private DWARF1ImportUtils() {
		// empty
	}
	
	/**
	 * Extracts a numeric attribute that may be encoded as Const, Ref, or Addr form.
	 * AT_stmt_list is one example where compilers differ in which form they use.
	 */
	static Optional<Long> extractNumericAttribute(DebugInfoEntry die, AttributeName name) {
		return die.getAttribute(name).flatMap(value -> switch (value) {
			case ConstAttributeValue constant -> Optional.of(constant.get().longValue());
			case RefAttributeValue reference -> Optional.of(reference.get());
			case AddrAttributeValue address -> Optional.of(address.get());
			default -> Optional.empty();
		});
	}

	static Optional<String> extractName(DebugInfoEntry die) {
		return die.<StringAttributeValue>getAttribute(AttributeName.NAME)
				.map(StringAttributeValue::get);
	}
	
	static Optional<LocationDescription> extractLocation(DebugInfoEntry die, DWARF1Program dwarfProgram) {
		return die.<BlockAttributeValue>getAttribute(AttributeName.LOCATION)
				.flatMap(av -> decodeLocation(av.get(), dwarfProgram));
		
	}
	
	private static Optional<LocationDescription> decodeLocation(byte[] encodedLocation, DWARF1Program program) {
		var bp = new ByteArrayProvider(encodedLocation);
		try {
			return LocationDescription.read(bp, program.isLittleEndian(), program.importsMwccExtensions());
		} catch (IOException e) {
			throw new IllegalArgumentException("Failed to parse location", e);
		}
	}

	/**
	 * Converts a byte array to a long value, respecting endianness.
	 * Only converts up to 8 bytes. If `bytes` is shorter than 8, it's padded with zeros.
	 *
	 * @param bytes The byte array to convert.
	 * @param isBigEndian True if the bytes should be interpreted as big-endian, false for little-endian.
	 * @return The long value.
	 */
	public static long bytesToLong(byte[] bytes, boolean isBigEndian) {
	    long value = 0;
	    int len = Math.min(bytes.length, 8); // Only read up to 8 bytes for a long

	    if (isBigEndian) {
	        for (int i = 0; i < len; i++) {
	            value = (value << 8) | (bytes[i] & 0xFF);
	        }
	    } else { // Little Endian
	        for (int i = 0; i < len; i++) {
	            value |= ((long) (bytes[i] & 0xFF)) << (i * 8);
	        }
	    }
	    return value;
	}
}
