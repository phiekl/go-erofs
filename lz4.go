// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package erofs

// decodeLZ4 decodes the LZ4 block in, to fill out. With partial, it stops
// once out is full, and else in must end there, as LZ4_decompress_safe
// and LZ4_decompress_safe_partial take a block.
func decodeLZ4(in, out []byte, partial bool) error {
	i, o := 0, 0
	// length reads the rest of a length from in, after the 15 of its
	// token's bits.
	length := func(n int) (int, bool) {
		for {
			if i >= len(in) {
				return 0, false
			}
			b := in[i]
			i++
			n += int(b)
			// Of no pcluster.
			if n > 1<<30 {
				return 0, false
			}
			if b != 255 {
				return n, true
			}
		}
	}
	for i < len(in) {
		token := in[i]
		i++
		lit := int(token >> 4)
		if lit == 15 {
			var ok bool
			if lit, ok = length(lit); !ok {
				return errCorrupt("lz4 literal length")
			}
		}
		if lit > len(in)-i {
			return errCorrupt("lz4 literals beyond the block")
		}
		if lit > len(out)-o {
			if !partial {
				return errCorrupt("lz4 data beyond %d bytes", len(out))
			}
			copy(out[o:], in[i:])
			return nil
		}
		copy(out[o:], in[i:i+lit])
		i += lit
		o += lit
		if i == len(in) {
			break
		}
		if partial && o == len(out) {
			return nil
		}
		if len(in)-i < 2 {
			return errCorrupt("lz4 match offset beyond the block")
		}
		offset := int(in[i]) | int(in[i+1])<<8
		i += 2
		if offset == 0 || offset > o {
			return errCorrupt("lz4 match offset %d at %d", offset, o)
		}
		match := int(token&15) + 4
		if match == 19 {
			var ok bool
			if match, ok = length(match); !ok {
				return errCorrupt("lz4 match length")
			}
		}
		if match > len(out)-o {
			if !partial {
				return errCorrupt("lz4 data beyond %d bytes", len(out))
			}
			match = len(out) - o
		}
		// Byte by byte where the match overlaps what it copies.
		if offset >= match {
			copy(out[o:o+match], out[o-offset:])
		} else {
			for k := range match {
				out[o+k] = out[o-offset+k]
			}
		}
		o += match
		if partial && o == len(out) {
			return nil
		}
	}
	if o != len(out) {
		return errCorrupt("lz4 data of %d bytes, not %d", o, len(out))
	}
	return nil
}
