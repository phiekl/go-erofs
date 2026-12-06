// SPDX-FileCopyrightText: The go-erofs Authors
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Changed from the EROFS project's go-erofs.

package erofs

import (
	"bytes"
	"encoding/binary"
	"io"
	"io/fs"
)

// dirent is a directory entry.
type dirent struct {
	name  string
	nid   uint64
	ftype uint8
}

// dirBlock reads the directory block at offset pos of the directory's
// data.
func dirBlock(d *dataReader, pos uint64, buf []byte) ([]byte, error) {
	n := min(uint64(len(buf)), d.vi.size-pos)
	b := buf[:n]
	if _, err := d.ReadAt(b, int64(pos)); err != nil && err != io.EOF {
		return nil, err
	}
	return b, nil
}

// blockEntries returns the number of entries in a directory block.
func blockEntries(b []byte) (int, error) {
	if len(b) < direntSize {
		return 0, errCorrupt("directory block of %d bytes", len(b))
	}
	nameoff := int(binary.LittleEndian.Uint16(b[8:]))
	if nameoff < direntSize || nameoff%direntSize != 0 || nameoff > len(b) {
		return 0, errCorrupt("first name offset %d in a directory block of %d bytes", nameoff, len(b))
	}
	return nameoff / direntSize, nil
}

// blockEntry returns entry i of block b, which holds n entries.
func blockEntry(b []byte, i, n int) (dirent, error) {
	le := binary.LittleEndian
	e := b[i*direntSize:]
	start := int(le.Uint16(e[8:]))
	end := len(b)
	if i+1 < n {
		end = int(le.Uint16(e[direntSize+8:]))
	}
	if start < n*direntSize || start > end || end > len(b) {
		return dirent{}, errCorrupt("directory entry name from %d to %d in a block of %d bytes", start, end, len(b))
	}
	name := b[start:end]
	// The last name of a block may end with zeros.
	if i+1 == n {
		if k := bytes.IndexByte(name, 0); k >= 0 {
			name = name[:k]
		}
	}
	if len(name) == 0 || len(name) > maxNameLen {
		return dirent{}, errCorrupt("directory entry name of %d bytes", len(name))
	}
	if bytes.IndexByte(name, '/') >= 0 || bytes.IndexByte(name, 0) >= 0 {
		return dirent{}, errCorrupt("invalid directory entry name %q", name)
	}
	return dirent{name: string(name), nid: le.Uint64(e), ftype: e[10]}, nil
}

// readDir returns a directory's entries, other than "." and "..", in the
// image's order, which is sorted by name.
func readDir(vi *inode) ([]dirent, error) {
	d := &dataReader{vi: vi}
	buf := make([]byte, vi.fsys.blockSize())
	var ents []dirent
	for pos := uint64(0); pos < vi.size; pos += uint64(len(buf)) {
		b, err := dirBlock(d, pos, buf)
		if err != nil {
			return nil, err
		}
		n, err := blockEntries(b)
		if err != nil {
			return nil, err
		}
		for i := range n {
			e, err := blockEntry(b, i, n)
			if err != nil {
				return nil, err
			}
			if e.name != "." && e.name != ".." {
				ents = append(ents, e)
			}
		}
	}
	return ents, nil
}

// lookup returns the directory entry called name. It binary-searches the
// directory's blocks, since entries are sorted by name across them.
func lookup(vi *inode, name string) (dirent, error) {
	d := &dataReader{vi: vi}
	bs := vi.fsys.blockSize()
	buf := make([]byte, bs)
	target := []byte(name)
	// Find the last block whose first name doesn't sort after name.
	lo, hi := uint64(0), (vi.size+bs-1)/bs
	var found []byte
	for lo < hi {
		mid := lo + (hi-lo)/2
		b, err := dirBlock(d, mid*bs, buf)
		if err != nil {
			return dirent{}, err
		}
		n, err := blockEntries(b)
		if err != nil {
			return dirent{}, err
		}
		first, err := blockEntry(b, 0, n)
		if err != nil {
			return dirent{}, err
		}
		if bytes.Compare([]byte(first.name), target) <= 0 {
			found = append(found[:0], b...)
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if found == nil {
		return dirent{}, fs.ErrNotExist
	}
	n, err := blockEntries(found)
	if err != nil {
		return dirent{}, err
	}
	l, r := 0, n
	for l < r {
		mid := l + (r-l)/2
		e, err := blockEntry(found, mid, n)
		if err != nil {
			return dirent{}, err
		}
		switch c := bytes.Compare([]byte(e.name), target); {
		case c == 0:
			return e, nil
		case c < 0:
			l = mid + 1
		default:
			r = mid
		}
	}
	return dirent{}, fs.ErrNotExist
}

// modeFtype returns the directory entry file type for an inode's mode, or
// 0 if the mode has no known type.
func modeFtype(mode uint16) uint8 {
	switch mode & modeTypeMask {
	case modeRegular:
		return ftRegular
	case modeDir:
		return ftDirectory
	case modeChar:
		return ftCharDevice
	case modeBlock:
		return ftBlockDevice
	case modeFIFO:
		return ftFIFO
	case modeSocket:
		return ftSocket
	case modeSymlink:
		return ftSymlink
	}
	return 0
}

// fileMode returns the fs.FileMode type bits for a directory entry's file
// type.
func fileMode(ftype uint8) fs.FileMode {
	switch ftype {
	case ftDirectory:
		return fs.ModeDir
	case ftCharDevice:
		return fs.ModeDevice | fs.ModeCharDevice
	case ftBlockDevice:
		return fs.ModeDevice
	case ftFIFO:
		return fs.ModeNamedPipe
	case ftSocket:
		return fs.ModeSocket
	case ftSymlink:
		return fs.ModeSymlink
	case ftRegular:
		return 0
	}
	return fs.ModeIrregular
}
