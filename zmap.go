// SPDX-FileCopyrightText: 2018-2019 HUAWEI, Inc. <https://www.huawei.com/>
// SPDX-FileCopyrightText: Gao Xiang <xiang@kernel.org>
// SPDX-FileCopyrightText: Huang Jianan <huangjianan@oppo.com>
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package erofs

import (
	"encoding/binary"
	"fmt"
)

// Mapping of compressed files, ported from erofs-utils's lib/zmap.c.

// zinfo holds what a compressed inode's map header says, and what is
// derived from it (see z_erofs_fill_inode_lazy).
type zinfo struct {
	advise       uint16
	algs         [2]uint8
	lclusterBits uint
	// idataSize is the size of the inline pcluster, if any.
	idataSize uint64
	// fragmentOff is the fragment's offset in the packed inode or, for an
	// inline pcluster, its position in the metadata.
	fragmentOff uint64
	// tailHeadLcn is the head lcluster of the tail extent.
	tailHeadLcn uint64
	extents     uint64
}

// recorder holds what has been read of the lclusters while one is mapped
// (see z_erofs_maprecorder).
type recorder struct {
	vi        *inode
	m         *mapping
	lcn       uint64
	typ, head uint8
	// clusterofs is where the head lcluster's extent starts within it.
	clusterofs uint64
	delta      [2]uint64
	pblk       uint64
	// cblks is the number of compressed blocks, or -1 if not known.
	cblks       int64
	nextPackOff uint64
	partialRef  bool
}

func align(x, a uint64) uint64 {
	return (x + a - 1) / a * a
}

// readMeta reads len(b) bytes of the inode's metadata at pos.
func (vi *inode) readMeta(b []byte, pos uint64) error {
	if pos >= 1<<62 {
		return errCorrupt("metadata at %d", pos)
	}
	return readFull(vi.meta, b, int64(pos))
}

func (r *recorder) loadFull(lcn uint64) error {
	vi := r.vi
	pos := align(vi.dataStart(), 8) + mapHeaderSize + 8 + lcn*lclusterIndex
	var di [lclusterIndex]byte
	if err := vi.readMeta(di[:], pos); err != nil {
		return err
	}
	le := binary.LittleEndian
	r.lcn = lcn
	r.nextPackOff = pos + lclusterIndex
	advise := le.Uint16(di[0:])
	r.typ = uint8(advise & liTypeMask)
	if r.typ == lclusterNonhead {
		r.clusterofs = 1 << vi.z.lclusterBits
		r.delta[0] = uint64(le.Uint16(di[4:]))
		if r.delta[0]&liD0CblkCnt != 0 {
			if vi.z.advise&(adviseBigPcluster1|adviseBigPcluster2) == 0 {
				return errCorrupt("compressed block count without big pclusters")
			}
			r.cblks = int64(r.delta[0] &^ liD0CblkCnt)
			r.delta[0] = 1
		}
		r.delta[1] = uint64(le.Uint16(di[6:]))
		return nil
	}
	r.partialRef = advise&liPartialRef != 0
	r.clusterofs = uint64(le.Uint16(di[2:]))
	if advise&liHole != 0 {
		r.cblks = 0
		r.pblk = nullAddr
	} else {
		r.pblk = uint64(le.Uint32(di[4:]))
	}
	return nil
}

// compactBits decodes lobits low bits, and the 2-bit type above them, at
// bit pos of in.
func compactBits(lobits uint, in []byte, pos uint) (uint64, uint8) {
	v := binary.LittleEndian.Uint32(in[pos/8:]) >> (pos & 7)
	return uint64(v & (1<<lobits - 1)), uint8(v>>lobits) & 3
}

// compactLookahead returns the distance from lcluster i of a pack to the
// next head lcluster, as far as the pack can tell.
func compactLookahead(lobits, encodebits, vcnt uint, in []byte, i uint) uint64 {
	var lo, d1 uint64
	for ; i < vcnt; i++ {
		var typ uint8
		lo, typ = compactBits(lobits, in, encodebits*i)
		if typ != lclusterNonhead {
			return d1
		}
		d1++
	}
	// The pack's last lcluster, a nonhead one, holds delta[1].
	if lo&liD0CblkCnt == 0 {
		d1 += lo - 1
	}
	return d1
}

func (r *recorder) loadCompact(lcn uint64, lookahead bool) error {
	vi := r.vi
	ebase := mapHeaderSize + align(vi.dataStart(), 8)
	bits := vi.z.lclusterBits
	totalidx := (vi.size + vi.fsys.blockSize() - 1) >> vi.fsys.blkBits
	big := vi.z.advise&adviseBigPcluster1 != 0
	if lcn >= totalidx || bits > 14 {
		return errCorrupt("lcluster %d of %d", lcn, totalidx)
	}
	r.lcn = lcn
	// Compacted 4B indexes come first, up to the 32-byte alignment of the
	// 2B ones.
	initial4B := ((32 - ebase%32) / 4) & 7
	var compacted2B uint64
	if vi.z.advise&adviseCompacted2B != 0 && initial4B < totalidx {
		compacted2B = (totalidx - initial4B) / 16 * 16
	}
	pos := ebase
	shift := uint(2)
	if lcn >= initial4B {
		pos += initial4B * 4
		lcn -= initial4B
		if lcn < compacted2B {
			shift = 1
		} else {
			pos += compacted2B * 2
			lcn -= compacted2B
		}
	}
	pos += lcn << shift

	var vcnt uint
	switch {
	case shift == 2 && bits <= 14:
		vcnt = 2
	case shift == 1 && bits <= 12:
		vcnt = 16
	default:
		return fmt.Errorf("compacted 2B indexes of %d-bit lclusters: %w", bits, ErrNotImplemented)
	}
	packSize := uint64(vcnt) << shift
	packStart := pos / packSize * packSize
	var pack [32]byte
	in := pack[:packSize]
	if err := vi.readMeta(in, packStart); err != nil {
		return err
	}
	r.nextPackOff = packStart + packSize
	lobits := max(bits, 12)
	encodebits := uint((packSize-4)*8) / vcnt
	i := int((pos - packStart) >> shift)

	lo, typ := compactBits(lobits, in, encodebits*uint(i))
	r.typ = typ
	if typ == lclusterNonhead {
		r.clusterofs = 1 << bits
		if lookahead {
			r.delta[1] = compactLookahead(lobits, encodebits, vcnt, in, uint(i))
		}
		if lo&liD0CblkCnt != 0 {
			if !big {
				return errCorrupt("compressed block count without big pclusters")
			}
			r.cblks = int64(lo &^ liD0CblkCnt)
			r.delta[0] = 1
			return nil
		}
		if i+1 != int(vcnt) {
			r.delta[0] = lo
			return nil
		}
		// The last lcluster of a pack holds delta[1], so delta[0] comes
		// from the one before it.
		lo, typ = compactBits(lobits, in, encodebits*uint(i-1))
		switch {
		case typ != lclusterNonhead:
			lo = 0
		case lo&liD0CblkCnt != 0:
			lo = 1
		}
		r.delta[0] = lo + 1
		return nil
	}
	r.clusterofs = lo
	r.delta[0] = 0
	// Count the head lcluster's block from the pack's first block.
	var nblk uint64
	if !big {
		nblk = 1
		for i > 0 {
			i--
			lo, typ = compactBits(lobits, in, encodebits*uint(i))
			if typ == lclusterNonhead {
				i -= int(lo)
			}
			if i >= 0 {
				nblk++
			}
		}
	} else {
		for i > 0 {
			i--
			lo, typ = compactBits(lobits, in, encodebits*uint(i))
			if typ == lclusterNonhead {
				if lo&liD0CblkCnt != 0 {
					i--
					nblk += lo &^ liD0CblkCnt
					continue
				}
				// In a big pcluster, a plain delta[0] must be at least 2.
				if lo <= 1 {
					return errCorrupt("delta[0] of %d in a big pcluster", lo)
				}
				i -= int(lo) - 2
				continue
			}
			nblk++
		}
	}
	r.pblk = uint64(binary.LittleEndian.Uint32(in[packSize-4:])) + nblk
	return nil
}

func (r *recorder) load(lcn uint64, lookahead bool) error {
	vi := r.vi
	var err error
	if vi.layout == layoutCompact {
		err = r.loadCompact(lcn, lookahead)
	} else {
		err = r.loadFull(lcn)
	}
	if err != nil {
		return err
	}
	if r.typ != lclusterNonhead && r.clusterofs >= 1<<vi.z.lclusterBits {
		return errCorrupt("cluster offset %d of lcluster %d", r.clusterofs, lcn)
	}
	return nil
}

// lookback finds the head lcluster of the extent. It starts distance
// lclusters before the one loaded, and follows each nonhead lcluster's
// delta[0] back from there until it reaches a head.
func (r *recorder) lookback(distance uint64) error {
	bits := r.vi.z.lclusterBits
	for distance != 0 && r.lcn >= distance {
		lcn := r.lcn - distance
		if err := r.load(lcn, false); err != nil {
			return err
		}
		if r.typ == lclusterNonhead {
			distance = r.delta[0]
			continue
		}
		r.head = r.typ
		r.m.la = lcn<<bits | r.clusterofs
		return nil
	}
	return errCorrupt("lookback distance %d at lcluster %d", distance, r.lcn)
}

// compressedLen finds the size of the head lcluster's pcluster.
func (r *recorder) compressedLen() error {
	vi := r.vi
	z := vi.z
	big1 := z.advise&adviseBigPcluster1 != 0
	big2 := z.advise&adviseBigPcluster2 != 0
	lcn := r.lcn + 1
	if (r.head == lclusterHead1 && !big1) ||
		((r.head == lclusterPlain || r.head == lclusterHead2) && !big2) ||
		lcn<<z.lclusterBits >= vi.size {
		if r.cblks < 0 {
			r.cblks = 1
		}
	}
	if r.cblks < 0 {
		if err := r.load(lcn, false); err != nil {
			return err
		}
		switch {
		case r.typ != lclusterNonhead:
			// The next lcluster is a head, so the pcluster is one block.
			if r.cblks < 0 {
				r.cblks = 1
			}
		case r.delta[0] != 1 || r.cblks < 0:
			return errCorrupt("no compressed block count at lcluster %d", lcn)
		}
	}
	if r.cblks == 0 {
		r.m.flags &^= mapMapped
	}
	r.m.plen = uint64(r.cblks) << vi.fsys.blkBits
	return nil
}

// decompressedLen finds the length of the extent, up to the next head.
func (r *recorder) decompressedLen() error {
	vi := r.vi
	m := r.m
	bits := vi.z.lclusterBits
	lcn, headLcn := r.lcn, m.la>>bits
	for {
		if lcn<<bits >= vi.size {
			m.llen = vi.size - m.la
			return nil
		}
		if err := r.load(lcn, true); err != nil {
			return err
		}
		if r.typ == lclusterNonhead {
			// mkfs.erofs before 1.0 wrote a delta[1] of 0.
			if r.delta[1] == 0 {
				r.delta[1] = 1
			}
		} else {
			if lcn != headLcn {
				break
			}
			r.delta[1] = 1
		}
		lcn += r.delta[1]
	}
	m.llen = lcn<<bits + r.clusterofs - m.la
	return nil
}

// mapFO maps m.la, or the end if findTail is set, in an inode with
// lcluster indexes (see z_erofs_map_blocks_fo). If full is set, the
// mapping runs to the end of its extent.
func (vi *inode) mapFO(m *mapping, findTail, full bool) error {
	z := vi.z
	fragment := z.advise&adviseFragmentPcl != 0
	ztail := z.idataSize != 0
	bits := z.lclusterBits
	ofs := m.la
	if findTail {
		ofs = vi.size - 1
	}
	if fragment && !findTail && z.tailHeadLcn == 0 {
		m.la, m.llen, m.flags = 0, vi.size, mapMapped|mapFragment
		return nil
	}
	r := recorder{vi: vi, m: m, cblks: -1}
	initial := ofs >> bits
	endoff := ofs & (1<<bits - 1)
	if err := r.load(initial, false); err != nil {
		return err
	}
	if findTail && ztail {
		z.fragmentOff = r.nextPackOff
	}
	m.flags = mapMapped | mapEncoded
	end := (r.lcn + 1) << bits
	if r.typ != lclusterNonhead && endoff >= r.clusterofs {
		r.head = r.typ
		m.la = r.lcn<<bits | r.clusterofs
		// A tail lcluster with an inline pcluster can hold three parts.
		if ztail && end > vi.size {
			end = vi.size
		}
	} else {
		if r.typ != lclusterNonhead {
			if r.lcn == 0 {
				return errCorrupt("lcluster 0 not starting an extent")
			}
			end = r.lcn<<bits | r.clusterofs
			m.flags |= mapFullMapped
			r.delta[0] = 1
		}
		if err := r.lookback(r.delta[0]); err != nil {
			return err
		}
	}
	if r.partialRef {
		m.flags |= mapPartialRef
	}
	m.llen = end - m.la
	if findTail {
		z.tailHeadLcn = r.lcn
		// With full indexes, the fragment's offset has 64 bits.
		if fragment && vi.layout == layoutCompressed {
			z.fragmentOff |= r.pblk << 32
		}
	}
	switch {
	case ztail && r.lcn == z.tailHeadLcn:
		m.flags |= mapMeta
		m.pa = z.fragmentOff
		m.plen = z.idataSize
		bs := vi.fsys.blockSize()
		if m.pa&(bs-1)+m.plen > bs {
			return errCorrupt("inline pcluster across blocks")
		}
	case fragment && r.lcn == z.tailHeadLcn:
		m.flags = mapMapped | mapFragment
	default:
		if r.pblk >= 1<<48 && r.pblk != nullAddr {
			return errCorrupt("block address %d", r.pblk)
		}
		m.pa = r.pblk << vi.fsys.blkBits
		if err := r.compressedLen(); err != nil {
			return err
		}
	}
	switch {
	case r.head == lclusterPlain:
		if z.advise&adviseInterlacedPcl != 0 && m.flags&mapMeta == 0 {
			m.alg = compressInterlaced
		} else {
			m.alg = compressShifted
		}
	case r.head == lclusterHead2:
		m.alg = z.algs[1]
	default:
		m.alg = z.algs[0]
	}
	if full {
		if err := r.decompressedLen(); err != nil {
			return err
		}
		m.flags |= mapFullMapped
	}
	return nil
}

// mapExtents maps m.la in an inode with extent records (see
// z_erofs_map_blocks_ext).
func (vi *inode) mapExtents(m *mapping) error {
	z := vi.z
	le := binary.LittleEndian
	interlaced := z.advise&adviseInterlacedPcl != 0
	recsz := uint64(4) << (z.advise >> adviseExtRecszBit & adviseExtRecszMask)
	pos := align(align(vi.dataStart(), 8)+mapHeaderSize, recsz)
	bmask := vi.fsys.blockSize() - 1
	lsize := uint64(1) << z.lclusterBits
	lend := vi.size
	var lstart, pa uint64
	var last bool
	var ext [32]byte
	rec := ext[:recsz]
	m.flags = 0
	if recsz <= extentPstartHi {
		if recsz <= extentPstartLo {
			if err := vi.readMeta(ext[:8], pos); err != nil {
				return err
			}
			pa = le.Uint64(ext[:])
			pos += 8
			lstart = 0
		} else {
			lstart = m.la / lsize * lsize
			pos += lstart >> z.lclusterBits * recsz
			pa = nullAddr
		}
		for ; lstart <= m.la; lstart += lsize {
			if err := vi.readMeta(rec, pos); err != nil {
				return err
			}
			m.plen = uint64(le.Uint32(rec))
			if pa != nullAddr {
				m.pa = pa
				pa += m.plen & extentPlenMask
			} else {
				m.pa = uint64(le.Uint32(rec[extentPstartLo:]))
			}
			pos += recsz
		}
		last = lstart >= align(lend, lsize)
		lend = min(lstart, lend)
		lstart -= lsize
	} else {
		lstart = lend
		l, r := uint64(0), z.extents
		for l < r {
			mid := l + (r-l)/2
			if err := vi.readMeta(rec, pos+mid*recsz); err != nil {
				return err
			}
			la := uint64(le.Uint32(rec[extentLstartLo:]))
			epa := uint64(le.Uint32(rec[extentPstartLo:])) | uint64(le.Uint32(rec[extentPstartHi:]))<<32
			if recsz > extentLstartHi {
				la |= uint64(le.Uint32(rec[extentLstartHi:])) << 32
			}
			if la > m.la {
				r = mid
				if la > lend {
					return errCorrupt("extent at %d beyond %d", la, lend)
				}
				lend = la
			} else {
				l = mid + 1
				if m.la == la {
					r = min(l+1, r)
				}
				lstart = la
				m.plen = uint64(le.Uint32(rec))
				m.pa = epa
			}
		}
		last = l >= z.extents
	}
	if lend < m.la {
		return errCorrupt("extent ending at %d before %d", lend, m.la)
	}
	if lstart < lend {
		m.la = lstart
		switch {
		case last && z.advise&adviseFragmentPcl != 0:
			m.flags = mapMapped | mapFragment
			z.fragmentOff = m.plen
			if recsz > extentPstartLo {
				z.fragmentOff |= m.pa << 32
			}
		case m.plen&extentPlenMask != 0:
			m.flags |= mapMapped | mapFullMapped | mapEncoded
			format := m.plen >> extentPlenFmtBit
			if m.plen&extentPlenPartial != 0 {
				m.flags |= mapPartialRef
			}
			m.plen &= extentPlenMask
			switch {
			case format > compressMax:
				// Like Linux, fail for an algorithm it doesn't know.
				// Shifted and interlaced data have no format number, so
				// they don't count.
				return fmt.Errorf("extent of compression format %d: %w", format, ErrNotImplemented)
			case format != 0:
				m.alg = uint8(format - 1)
			case interlaced && (m.pa|m.plen)&bmask == 0:
				m.alg = compressInterlaced
			default:
				m.alg = compressShifted
			}
		}
	}
	m.llen = lend - m.la
	return nil
}

// zinit reads the map header of a compressed inode, once (see
// z_erofs_fill_inode_lazy).
func (vi *inode) zinit() error {
	if vi.z != nil {
		return nil
	}
	f := vi.fsys
	var h [mapHeaderSize]byte
	if err := vi.readMeta(h[:], align(vi.dataStart(), 8)); err != nil {
		return fmt.Errorf("reading the map header: %w", err)
	}
	le := binary.LittleEndian
	z := &zinfo{}
	// If the header's top bit is set, the whole file is in the packed
	// inode, and the other bits give its offset there.
	if h[7]>>fragmentInodeBit != 0 {
		z.advise = adviseFragmentPcl
		z.fragmentOff = le.Uint64(h[:]) &^ (1 << 63)
		vi.z = z
		return nil
	}
	z.advise = le.Uint16(h[4:])
	z.lclusterBits = f.blkBits + uint(h[7]&15)
	if vi.layout == layoutCompressed && z.advise&adviseExtents != 0 {
		z.extents = uint64(le.Uint32(h[0:])) | uint64(le.Uint16(h[6:]))<<32
		vi.z = z
		return nil
	}
	for i := range z.algs {
		z.algs[i] = h[6] >> (4 * i) & 15
		if z.algs[i] >= compressMax {
			return fmt.Errorf("compression algorithm %d: %w", z.algs[i], ErrNotImplemented)
		}
	}
	if z.advise&adviseFragmentPcl != 0 {
		z.fragmentOff = uint64(le.Uint32(h[0:]))
	} else if z.advise&adviseInlinePcl != 0 {
		z.idataSize = uint64(le.Uint16(h[2:]))
	}
	if f.incompat&featureIncompatBigPcluster == 0 && z.advise&(adviseBigPcluster1|adviseBigPcluster2) != 0 {
		return errCorrupt("big pclusters without the feature")
	}
	if vi.layout == layoutCompact && (z.advise&adviseBigPcluster1 == 0) != (z.advise&adviseBigPcluster2 == 0) {
		return errCorrupt("compact indexes of big pclusters of one head only")
	}
	vi.z = z
	if z.idataSize != 0 || z.advise&adviseFragmentPcl != 0 {
		var m mapping
		if err := vi.mapFO(&m, true, false); err != nil {
			vi.z = nil
			return fmt.Errorf("finding the tail: %w", err)
		}
	}
	return nil
}

// mapCompressed maps la in a compressed inode (see
// z_erofs_map_blocks_iter), up to the end of its extent if full is set.
func (vi *inode) mapCompressed(la uint64, full bool) (mapping, error) {
	m := mapping{la: la}
	if la >= vi.size {
		return m, nil
	}
	if err := vi.zinit(); err != nil {
		return m, err
	}
	var err error
	if vi.layout == layoutCompressed && vi.z.advise&adviseExtents != 0 {
		err = vi.mapExtents(&m)
	} else {
		err = vi.mapFO(&m, false, full)
	}
	if err != nil {
		return m, err
	}
	return m, vi.checkMapping(&m)
}

// checkMapping rejects a mapping of compressed data that the image can't
// hold or that this package can't decompress (see
// z_erofs_map_sanity_check).
func (vi *inode) checkMapping(m *mapping) error {
	if m.flags&(mapMapped|mapEncoded) != mapMapped|mapEncoded {
		return nil
	}
	switch {
	case m.alg < compressMax:
		if vi.fsys.algs&(1<<m.alg) == 0 {
			return errCorrupt("compression algorithm %d not in the super block", m.alg)
		}
	case m.alg > compressInterlaced:
		return fmt.Errorf("compression algorithm %d: %w", m.alg, ErrNotImplemented)
	case m.llen > m.plen:
		return errCorrupt("%d bytes of uncompressed data in %d", m.llen, m.plen)
	}
	if m.plen > pclusterMaxSize || m.llen > pclusterMaxDSize {
		return fmt.Errorf("pcluster of %d bytes, %d decompressed: %w", m.plen, m.llen, ErrNotImplemented)
	}
	if m.flags&mapMeta == 0 && (m.pa+m.plen < m.pa || (m.pa+m.plen)>>vi.fsys.blkBits >= 1<<48) {
		return errCorrupt("pcluster at %d", m.pa)
	}
	return nil
}
