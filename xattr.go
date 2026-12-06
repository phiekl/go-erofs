// SPDX-FileCopyrightText: The go-erofs Authors
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Changed from the EROFS project's go-erofs.

package erofs

import (
	"encoding/binary"
	"fmt"
	"io"
)

// xattrs returns the extended attributes of the inode, by name.
func (vi *inode) xattrs() (map[string]string, error) {
	if vi.xsize == 0 {
		return nil, nil
	}
	f := vi.fsys
	body := make([]byte, vi.xsize)
	if err := vi.readMeta(body, vi.loc+vi.isize); err != nil {
		return nil, fmt.Errorf("reading xattrs: %w", err)
	}
	shared := int(body[4])
	if xattrHeaderSize+4*shared > len(body) {
		return nil, errCorrupt("%d shared xattrs in %d bytes", shared, len(body))
	}
	attrs := map[string]string{}
	if shared > 0 {
		r, err := f.meta(f.compat&featureCompatSharedXattrInBox != 0)
		if err != nil {
			return nil, err
		}
		for i := range shared {
			id := uint64(binary.LittleEndian.Uint32(body[xattrHeaderSize+4*i:]))
			pos := f.xattrBlkAddr<<f.blkBits + id*4
			if err := readXattr(f, r, pos, attrs); err != nil {
				return nil, fmt.Errorf("shared xattr %d: %w", id, err)
			}
		}
	}
	entries := body[xattrHeaderSize+4*shared:]
	for len(entries) > 0 {
		n, err := parseXattr(f, entries, attrs)
		if err != nil {
			return nil, err
		}
		entries = entries[n:]
	}
	return attrs, nil
}

// readXattr reads the xattr at pos in r into attrs.
func readXattr(f *FS, r io.ReaderAt, pos uint64, attrs map[string]string) error {
	if pos >= 1<<62 {
		return errCorrupt("xattr at %d", pos)
	}
	var h [xattrEntrySize]byte
	if err := readFull(r, h[:], int64(pos)); err != nil {
		return err
	}
	size := xattrEntrySize + int(h[0]) + int(binary.LittleEndian.Uint16(h[2:]))
	e := make([]byte, size)
	if err := readFull(r, e, int64(pos)); err != nil {
		return err
	}
	_, err := parseXattr(f, e, attrs)
	return err
}

// parseXattr adds the xattr at the start of b to attrs. It returns the
// xattr's size including the padding after it, but no more than len(b).
func parseXattr(f *FS, b []byte, attrs map[string]string) (int, error) {
	if len(b) < xattrEntrySize {
		return 0, errCorrupt("xattr entry of %d bytes", len(b))
	}
	nameLen, index := int(b[0]), b[1]
	valueLen := int(binary.LittleEndian.Uint16(b[2:]))
	size := xattrEntrySize + nameLen + valueLen
	if size > len(b) {
		return 0, errCorrupt("xattr entry of %d bytes in %d", size, len(b))
	}
	var infix string
	if index&xattrLongPrefix != 0 {
		prefixes, err := f.longPrefixes()
		if err != nil {
			return 0, err
		}
		i := int(index & xattrLongPrefixMask)
		index = 0
		if i < len(prefixes) {
			index, infix = prefixes[i].base, prefixes[i].infix
		}
	}
	// Linux leaves out xattrs whose prefix it doesn't know.
	if int(index) < len(xattrPrefixes) && xattrPrefixes[index] != "" {
		name := xattrPrefixes[index] + infix + string(b[xattrEntrySize:xattrEntrySize+nameLen])
		attrs[name] = string(b[xattrEntrySize+nameLen : size])
	}
	return min(int(align(uint64(size), 4)), len(b)), nil
}

// longPrefix is a long xattr name prefix: a standard prefix followed by
// an infix.
type longPrefix struct {
	base  uint8
	infix string
}

// longPrefixes caches the long xattr name prefixes after a successful load
// and retries on the next access if loading fails.
func (f *FS) longPrefixes() ([]longPrefix, error) {
	f.prefixesMu.Lock()
	defer f.prefixesMu.Unlock()
	if !f.prefixesRead {
		prefixes, err := f.readLongPrefixes()
		if err != nil {
			return nil, err
		}
		f.prefixes, f.prefixesRead = prefixes, true
	}
	return f.prefixes, nil
}

func (f *FS) readLongPrefixes() ([]longPrefix, error) {
	if f.prefixCount == 0 {
		return nil, nil
	}
	// Long prefixes are in the metabox inode, whatever its nid, or in the
	// packed inode, unless they are stored plain (see
	// erofs_xattr_prefixes_init).
	var r io.ReaderAt = f.r
	if f.compat&featureCompatPlainXattrPrefix == 0 {
		switch {
		case f.incompat&featureIncompatMetabox != 0:
			r = &f.metabox
		case f.packedNid != 0:
			r = &f.packed
		}
	}
	prefixes := make([]longPrefix, f.prefixCount)
	pos := uint64(f.prefixStart) * 4
	for i := range prefixes {
		pos = align(pos, 4)
		var n [2]byte
		if err := readFull(r, n[:], int64(pos)); err != nil {
			return nil, fmt.Errorf("long xattr prefix %d: %w", i, err)
		}
		size := int(binary.LittleEndian.Uint16(n[:]))
		if size < 1 || size > maxNameLen+1 {
			return nil, errCorrupt("long xattr prefix %d of %d bytes", i, size)
		}
		b := make([]byte, size)
		if err := readFull(r, b, int64(pos+2)); err != nil {
			return nil, fmt.Errorf("long xattr prefix %d: %w", i, err)
		}
		pos += 2 + uint64(size)
		prefixes[i] = longPrefix{base: b[0], infix: string(b[1:])}
	}
	return prefixes, nil
}
