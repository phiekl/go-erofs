// SPDX-FileCopyrightText: Li Guifu <blucerlee@gmail.com>
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package erofs

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
)

// Inode mode bits, as in Linux.
const (
	modeTypeMask = 0o170000
	modeSocket   = 0o140000
	modeSymlink  = 0o120000
	modeRegular  = 0o100000
	modeBlock    = 0o060000
	modeDir      = 0o040000
	modeChar     = 0o020000
	modeFIFO     = 0o010000
)

// inode is an inode as read from the image (see erofs-utils's
// erofs_read_inode_from_disk).
type inode struct {
	fsys *FS
	nid  uint64
	// meta is the reader for the inode, its xattrs, inline data and
	// indexes, which start at loc.
	meta   io.ReaderAt
	loc    uint64
	layout uint8
	// isize is the size of the inode itself, and xsize is the size of its
	// xattrs.
	isize, xsize uint64
	mode         uint16
	nlink        uint32
	uid, gid     uint32
	size         uint64
	mtime        int64
	mtimeNsec    uint32
	// blkaddr is the first block of a flat inode's data, or nullAddr.
	blkaddr    uint64
	rdev       uint32
	chunkFmt   uint16
	chunkBits  uint
	dotOmitted bool

	// z is the compression index header, once it has been read.
	z *zinfo
}

// inode reads the inode with the given nid.
func (f *FS) inode(nid uint64) (*inode, error) {
	inMetabox := nid>>nidMetaboxBit != 0
	meta, err := f.meta(inMetabox)
	if err != nil {
		return nil, err
	}
	var base uint64
	if !inMetabox {
		base = f.metaBlkAddr << f.blkBits
	}
	slot := nid & nidMask
	// No image reaches this far, even with 48-bit block addresses.
	if slot >= 1<<(48+maxBlockBits-islotBits) {
		return nil, errCorrupt("nid %d beyond any image", nid)
	}
	vi := &inode{fsys: f, nid: nid, meta: meta, loc: base + slot<<islotBits}
	if vi.loc >= 1<<62 {
		return nil, errCorrupt("nid %d beyond any image", nid)
	}
	if err := vi.read(); err != nil {
		return nil, fmt.Errorf("inode %d: %w", nid, err)
	}
	return vi, nil
}

// read reads the inode from its location.
func (vi *inode) read() error {
	f := vi.fsys
	buf := make([]byte, extendedInodeSize)
	// If a compact inode ends the image, a short read just means that the
	// read reached the end.
	n, err := vi.meta.ReadAt(buf, int64(vi.loc))
	if err != nil && err != io.EOF {
		return err
	}
	if n < compactInodeSize {
		return errCorrupt("beyond the end")
	}
	le := binary.LittleEndian
	ifmt := le.Uint16(buf)
	if ifmt&^inodeFormatAll != 0 {
		return fmt.Errorf("unsupported i_format 0x%x: %w", ifmt, ErrNotImplemented)
	}
	vi.layout = uint8(ifmt >> inodeLayoutBit & inodeLayoutMask)
	if vi.layout >= layoutMax {
		return fmt.Errorf("unsupported data layout %d: %w", vi.layout, ErrNotImplemented)
	}
	xcount := le.Uint16(buf[2:])
	if xcount != 0 {
		vi.xsize = xattrHeaderSize + 4*uint64(xcount-1)
	}
	vi.mode = le.Uint16(buf[4:])
	nb := uint64(le.Uint16(buf[6:]))
	var iu uint32
	addrMask := uint64(1)<<48 - 1
	if ifmt&inodeVersionMask != 0 {
		if n < extendedInodeSize {
			return errCorrupt("extended inode beyond the end")
		}
		vi.isize = extendedInodeSize
		vi.size = le.Uint64(buf[8:])
		iu = le.Uint32(buf[16:])
		vi.uid = le.Uint32(buf[24:])
		vi.gid = le.Uint32(buf[28:])
		vi.mtime = int64(le.Uint64(buf[32:]))
		vi.mtimeNsec = le.Uint32(buf[40:])
		vi.nlink = le.Uint32(buf[44:])
	} else {
		vi.isize = compactInodeSize
		vi.size = uint64(le.Uint32(buf[8:]))
		vi.mtime = f.epoch + int64(le.Uint32(buf[12:]))
		vi.mtimeNsec = f.fixedNsec
		iu = le.Uint32(buf[16:])
		vi.uid = uint32(le.Uint16(buf[24:]))
		vi.gid = uint32(le.Uint16(buf[26:]))
		if vi.mode&modeTypeMask != modeDir && ifmt>>inodeNlink1Bit&1 != 0 {
			vi.nlink = 1
		} else {
			vi.nlink = uint32(nb)
			nb = 0
			addrMask = 1<<32 - 1
		}
	}
	if vi.size > math.MaxInt64 {
		return errCorrupt("size %d", vi.size)
	}
	switch vi.mode & modeTypeMask {
	case modeDir:
		vi.dotOmitted = ifmt>>inodeDotOmitted&1 != 0
		fallthrough
	case modeRegular, modeSymlink:
		vi.blkaddr = uint64(iu) | nb<<32
		if vi.layout == layoutFlatPlain && (vi.blkaddr^nullAddr)&addrMask == 0 {
			vi.blkaddr = nullAddr
		}
	case modeChar, modeBlock:
		vi.rdev = iu
	case modeFIFO, modeSocket:
	default:
		return errCorrupt("mode 0%o", vi.mode)
	}
	if vi.layout == layoutChunkBased {
		vi.chunkFmt = uint16(iu)
		if vi.chunkFmt&^chunkFormatAll != 0 {
			return fmt.Errorf("unsupported chunk format 0x%x: %w", vi.chunkFmt, ErrNotImplemented)
		}
		vi.chunkBits = f.blkBits + uint(vi.chunkFmt&chunkBlkBitsMask)
		if vi.chunkBits > 47 {
			return errCorrupt("chunks of %d bits", vi.chunkBits)
		}
	}
	return nil
}

// dataStart returns where the inode's inline data or indexes start, after
// its xattrs.
func (vi *inode) dataStart() uint64 {
	return vi.loc + vi.isize + vi.xsize
}

// compressed reports whether the inode's data is compressed.
func (vi *inode) compressed() bool {
	return vi.layout == layoutCompressed || vi.layout == layoutCompact
}
