// SPDX-FileCopyrightText: 2020 Gao Xiang <hsiangkao@aol.com>
// SPDX-FileCopyrightText: Huang Jianan <huangjianan@oppo.com>
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package erofs

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

// Flags of a mapping.
const (
	mapMapped = 1 << iota
	// mapMeta is of data in the inode's metadata, as inline data.
	mapMeta
	mapEncoded
	// mapFullMapped is of a mapping to the end of its extent.
	mapFullMapped
	// mapFragment is of data in the packed inode.
	mapFragment
	mapPartialRef
)

// mapping is where the data at la of a file is (see erofs-utils's
// erofs_map_blocks): llen bytes of it in plen bytes at pa, compressed with
// alg if mapEncoded is set, of the device of id device.
type mapping struct {
	la, llen uint64
	pa, plen uint64
	device   uint16
	alg      uint8
	flags    uint
}

// mapFlat returns the mapping at la of an uncompressed inode (see
// erofs-utils's __erofs_map_blocks).
func (vi *inode) mapFlat(la uint64) (mapping, error) {
	f := vi.fsys
	m := mapping{la: la}
	if la >= vi.size {
		return m, nil
	}
	bs := f.blockSize()
	if vi.layout != layoutChunkBased {
		tail := uint64(0)
		if vi.layout == layoutFlatInline {
			tail = 1
		}
		if tail == 0 && vi.blkaddr == nullAddr {
			m.llen = vi.size - la
			m.plen = m.llen
			return m, nil
		}
		pos := ((vi.size+bs-1)>>f.blkBits - tail) << f.blkBits
		m.flags = mapMapped
		if la < pos {
			if vi.blkaddr >= 1<<48 {
				return m, errCorrupt("block address %d", vi.blkaddr)
			}
			m.pa = vi.blkaddr<<f.blkBits + la
			m.llen = pos - la
		} else {
			m.pa = vi.dataStart() + la&(bs-1)
			m.llen = vi.size - la
			m.flags |= mapMeta
			if m.pa&(bs-1)+m.llen > bs {
				return m, errCorrupt("inline data across blocks")
			}
		}
		m.plen = m.llen
		return m, nil
	}

	unit := uint64(blockMapEntrySize)
	if vi.chunkFmt&chunkIndexes != 0 {
		unit = chunkIndexSize
	}
	chunk := la >> vi.chunkBits
	pos := (vi.dataStart()+unit-1)/unit*unit + unit*chunk
	var idx [chunkIndexSize]byte
	if err := readFull(vi.meta, idx[:unit], int64(pos)); err != nil {
		return m, fmt.Errorf("reading chunk index %d: %w", chunk, err)
	}
	le := binary.LittleEndian
	m.la = chunk << vi.chunkBits
	m.llen = min(1<<vi.chunkBits, (vi.size-m.la+bs-1)/bs*bs)
	m.plen = m.llen
	if unit == chunkIndexSize {
		mask := uint64(1)<<32 - 1
		if vi.chunkFmt&chunk48Bit != 0 {
			mask = 1<<48 - 1
		}
		start := (uint64(le.Uint16(idx[0:]))<<32 | uint64(le.Uint32(idx[4:]))) & mask
		if (start^nullAddr)&mask != 0 {
			m.device = le.Uint16(idx[2:]) & f.deviceIDMask
			m.pa = start << f.blkBits
			m.flags = mapMapped
		}
	} else if start := le.Uint32(idx[:]); start != ^uint32(0) {
		m.pa = uint64(start) << f.blkBits
		m.flags = mapMapped
	}
	return m, nil
}

// dataReader reads the data of an inode, decompressing it as needed, and
// keeps the last extent it decompressed.
type dataReader struct {
	vi *inode
	// extent is the data from la of the extent last decompressed.
	la     uint64
	extent []byte
	valid  bool
	// raw is a buffer of compressed data.
	raw []byte
}

// ReadAt reads the data at off.
func (d *dataReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errCorrupt("negative position %d", off)
	}
	size := d.vi.size
	if uint64(off) >= size {
		return 0, io.EOF
	}
	pos := uint64(off)
	end := min(pos+uint64(len(p)), size)
	n := 0
	for pos < end {
		k, err := d.readSome(p[n:end-uint64(off)], pos)
		n += k
		pos += uint64(k)
		if err != nil {
			return n, err
		}
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// readSome reads the data at pos into p, at least one byte, as far as its
// mapping goes.
func (d *dataReader) readSome(p []byte, pos uint64) (int, error) {
	vi := d.vi
	if d.valid && pos >= d.la && pos-d.la < uint64(len(d.extent)) {
		return copy(p, d.extent[pos-d.la:]), nil
	}
	var m mapping
	var err error
	if vi.compressed() {
		m, err = vi.mapCompressed(pos, true)
	} else {
		m, err = vi.mapFlat(pos)
	}
	if err != nil {
		return 0, err
	}
	if pos < m.la || pos-m.la >= m.llen {
		return 0, errCorrupt("mapping of %d bytes at %d for position %d", m.llen, m.la, pos)
	}
	n := int(min(uint64(len(p)), m.la+m.llen-pos))
	p = p[:n]
	switch {
	case m.flags&mapMapped == 0:
		clear(p)
		return n, nil
	case m.flags&mapFragment != 0:
		if vi.nid == vi.fsys.packedNid {
			return 0, errCorrupt("a fragment of the packed inode")
		}
		if err := readFull(&vi.fsys.packed, p, int64(vi.z.fragmentOff+pos-m.la)); err != nil {
			return 0, fmt.Errorf("reading a fragment: %w", err)
		}
		return n, nil
	case m.flags&mapEncoded == 0:
		r := vi.meta
		pa := m.pa
		if m.flags&mapMeta == 0 {
			if r, pa, err = vi.fsys.mapDevice(m.device, m.pa); err != nil {
				return 0, err
			}
		}
		if err := readFull(r, p, int64(pa+pos-m.la)); err != nil {
			return 0, err
		}
		return n, nil
	}
	if err := d.decompress(m); err != nil {
		return 0, err
	}
	return copy(p, d.extent[pos-d.la:]), nil
}

// decompress decompresses the extent of m, to keep it.
func (d *dataReader) decompress(m mapping) error {
	vi := d.vi
	d.valid = false
	if uint64(cap(d.raw)) < m.plen {
		d.raw = make([]byte, m.plen)
	}
	raw := d.raw[:m.plen]
	r, pa := vi.meta, m.pa
	if m.flags&mapMeta == 0 {
		var err error
		if r, pa, err = vi.fsys.mapDevice(0, m.pa); err != nil {
			return err
		}
	}
	if err := readFull(r, raw, int64(pa)); err != nil {
		return fmt.Errorf("reading a pcluster: %w", err)
	}
	if uint64(cap(d.extent)) < m.llen {
		d.extent = make([]byte, m.llen)
	}
	d.extent = d.extent[:m.llen]
	req := request{
		in:      raw,
		out:     d.extent,
		alg:     m.alg,
		partial: m.flags&mapFullMapped == 0 || m.flags&mapPartialRef != 0,
		blkBits: vi.fsys.blkBits,
		// As of LZ4 data the zero padding feature is, as of others.
		zeroPadding: vi.fsys.incompat&featureIncompatZeroPadding != 0,
	}
	if m.alg == compressInterlaced {
		req.interlacedOffset = m.la & (vi.fsys.blockSize() - 1)
	}
	if err := decompress(&req); err != nil {
		return fmt.Errorf("decompressing %d bytes at %d: %w", m.llen, m.la, err)
	}
	d.la, d.valid = m.la, true
	return nil
}

// sharedData reads the data of the packed or metabox inode, loading it
// on first use, for any goroutine.
type sharedData struct {
	fsys *FS
	nid  uint64
	what string
	// zeroNid is set if nid 0 is an inode, and not none.
	zeroNid bool

	once sync.Once
	err  error
	mu   sync.Mutex
	r    *dataReader
}

func (s *sharedData) ReadAt(p []byte, off int64) (int, error) {
	s.once.Do(func() {
		if s.nid == 0 && !s.zeroNid {
			s.err = errCorrupt("no %s", s.what)
			return
		}
		vi, err := s.fsys.inode(s.nid)
		if err != nil {
			s.err = fmt.Errorf("%s: %w", s.what, err)
			return
		}
		s.r = &dataReader{vi: vi}
	})
	if s.err != nil {
		return 0, s.err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.r.ReadAt(p, off)
}
