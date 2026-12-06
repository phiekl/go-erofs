// SPDX-FileCopyrightText: The go-erofs Authors
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Package erofs reads EROFS images through [io/fs], compressed or not.
//
// [Open] reads an image's superblock and returns an [FS]. Compressed files
// are decompressed, and holes read as zeros. Data on extra devices is read
// through readers supplied with [WithExtraDevices] or through the image
// reader for a flattened image. The [fs.FileInfo] of an entry gives its
// inode as a [*Stat] from Sys.
//
// This package is derived from the EROFS project's [go-erofs], which reads
// only uncompressed images. The writer has been removed, and support has
// been added for compressed files and newer format features.
//
// [go-erofs]: https://github.com/erofs/go-erofs
package erofs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math"
	"sync"
)

var (
	// ErrInvalid is returned for an image with invalid or corrupt data. It
	// is wrapped with more details.
	ErrInvalid = fs.ErrInvalid

	// ErrInvalidSuperblock is returned when the data isn't an EROFS
	// superblock.
	ErrInvalidSuperblock = fmt.Errorf("invalid super block: %w", ErrInvalid)

	// ErrNotImplemented is returned for a format feature that this package
	// doesn't support, such as a newer one.
	ErrNotImplemented = errors.New("not implemented")

	// ErrNotDirectory is returned when a path goes through something that
	// isn't a directory.
	ErrNotDirectory = errors.New("not a directory")

	// ErrIsDirectory is returned when a directory is read as a file.
	ErrIsDirectory = errors.New("is a directory")

	// ErrLoop is returned when a path goes through too many symlinks.
	ErrLoop = fmt.Errorf("too many symlinks: %w", ErrInvalid)

	// ErrNoDevice indicates that extra device data is unavailable. It is
	// returned for a nil device reader or when a flattened image has no
	// mapping for the device or ends before the requested bytes are read.
	ErrNoDevice = errors.New("extra device data not available")
)

// errCorrupt returns an error that wraps ErrInvalid, with a message
// formatted from format and args.
func errCorrupt(format string, args ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, args...), ErrInvalid)
}

type options struct {
	extraDevices []io.ReaderAt
}

// OpenOpt is an option for Open.
type OpenOpt func(*options)

// WithExtraDevices supplies one reader per extra device, in device-table
// order. A nil reader leaves that device unavailable.
//
// With no extra device readers, [Open] treats the image as flattened. A
// nonzero unified block address gives the start of a device's range in the
// image reader. Any bytes within that range are read as device data,
// including padding. Reads outside the declared range return [ErrInvalid].
// Reading a device whose unified address is zero, or reaching the end of
// the image reader before a mapped read completes, returns [ErrNoDevice].
func WithExtraDevices(devices ...io.ReaderAt) OpenOpt {
	return func(o *options) {
		o.extraDevices = append(o.extraDevices, devices...)
	}
}

// FS is an EROFS image. Its methods are safe for concurrent use.
// On an open file, concurrent ReadAt calls are safe and can overlap Close.
// Serialize other operations on the same file.
type FS struct {
	r       io.ReaderAt
	blkBits uint
	compat  uint32
	// incompat holds the feature bits needed to read the image.
	incompat uint32
	rootNid  uint64
	// packedNid is the nid of the packed inode, which holds fragments, or
	// 0 if there is none. metaboxNid is the nid of the metabox inode, which
	// holds the inodes whose nids have nidMetaboxBit set. The metabox
	// feature bit says whether there is one, and its nid may be 0.
	packedNid, metaboxNid     uint64
	metaBlkAddr, xattrBlkAddr uint64
	// Compact inodes record their mtimes relative to epoch, and all share
	// the nanoseconds fixedNsec.
	epoch     int64
	fixedNsec uint32
	// algs has a bit set for each compression algorithm the image uses.
	algs         uint16
	prefixStart  uint32
	prefixCount  uint8
	devices      []device
	deviceIDMask uint16
	// flat indicates that extra devices are read through the image reader.
	flat bool

	prefixesMu   sync.Mutex
	prefixes     []longPrefix
	prefixesRead bool

	packed  sharedData
	metabox sharedData
}

// device describes an extra device in the image's device table. A nonzero
// uniaddr gives its first block in the image's unified address space.
type device struct {
	r               io.ReaderAt
	blocks, uniaddr uint64
}

// Open reads the superblock of the EROFS image in r and returns an FS that
// reads files from r as needed. The caller remains responsible for closing
// r.
func Open(r io.ReaderAt, opts ...OpenOpt) (*FS, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	sb := make([]byte, superMaxSize)
	// In an image shorter than the largest superblock, a short read just
	// means that the read reached the end of the image.
	n, err := r.ReadAt(sb, superOffset)
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("reading the super block: %w", err)
	}
	if n < superBaseSize {
		return nil, fmt.Errorf("image too short for a super block: %w", ErrInvalidSuperblock)
	}
	le := binary.LittleEndian
	if le.Uint32(sb) != superMagic {
		return nil, fmt.Errorf("no EROFS magic number: %w", ErrInvalidSuperblock)
	}
	f := &FS{
		r:            r,
		blkBits:      uint(sb[12]),
		compat:       le.Uint32(sb[8:]),
		incompat:     le.Uint32(sb[80:]),
		metaBlkAddr:  uint64(le.Uint32(sb[40:])),
		xattrBlkAddr: uint64(le.Uint32(sb[44:])),
		epoch:        int64(le.Uint64(sb[24:])),
		fixedNsec:    le.Uint32(sb[32:]),
		prefixCount:  sb[91],
		prefixStart:  le.Uint32(sb[92:]),
		packedNid:    le.Uint64(sb[96:]),
	}
	if f.blkBits < minBlockBits || f.blkBits > maxBlockBits {
		return nil, fmt.Errorf("unsupported block size bits %d: %w", f.blkBits, ErrInvalidSuperblock)
	}
	if unknown := f.incompat &^ featureIncompatAll; unknown != 0 {
		return nil, fmt.Errorf("unsupported incompatible features 0x%x: %w", unknown, ErrNotImplemented)
	}
	size := superBaseSize + int(sb[13])*superSlotSize
	if f.compat&featureCompatSuperChecksum != 0 {
		if err := f.checkChecksum(le.Uint32(sb[4:])); err != nil {
			return nil, err
		}
	}
	// Fields past the superblock's size are reserved, as in an older
	// image, so clear them.
	clear(sb[min(size, len(sb)):])
	f.rootNid = uint64(le.Uint16(sb[14:]))
	if f.incompat&featureIncompat48Bit != 0 {
		if nid := le.Uint64(sb[112:]); nid != 0 {
			f.rootNid = nid
		}
	}
	if f.packedNid>>nidMetaboxBit != 0 {
		return nil, fmt.Errorf("packed inode in the metabox: %w", ErrInvalidSuperblock)
	}
	if f.incompat&featureIncompatMetabox != 0 {
		if size <= 128 {
			return nil, fmt.Errorf("metabox without its nid: %w", ErrInvalidSuperblock)
		}
		f.metaboxNid = le.Uint64(sb[128:])
		if f.metaboxNid>>nidMetaboxBit != 0 {
			return nil, fmt.Errorf("metabox inode in the metabox: %w", ErrInvalidSuperblock)
		}
	}
	if err := f.readCompression(sb); err != nil {
		return nil, err
	}
	if err := f.readDevices(sb, o.extraDevices); err != nil {
		return nil, err
	}
	f.packed = sharedData{fsys: f, nid: f.packedNid, what: "packed inode"}
	f.metabox = sharedData{fsys: f, nid: f.metaboxNid, what: "metabox inode", zeroNid: true}
	return f, nil
}

// checkChecksum checks the superblock's block against the checksum sum,
// as Linux does. The checksum covers the bytes from just after the
// checksum field to the end of the block that holds the superblock.
func (f *FS) checkChecksum(sum uint32) error {
	n := 1 << f.blkBits
	if n > superOffset {
		n -= superOffset
	}
	n -= 8
	data := make([]byte, n)
	if err := readFull(f.r, data, superOffset+8); err != nil {
		return fmt.Errorf("reading the super block's block: %w", err)
	}
	// This is Linux's crc32c, which skips Go's inversions. The seed is its
	// state after the magic number and a zeroed checksum field, which
	// aren't read.
	const seed = 0x5045b54a
	if got := ^crc32.Update(^uint32(seed), crc32.MakeTable(crc32.Castagnoli), data); got != sum {
		return fmt.Errorf("super block checksum 0x%08x, not 0x%08x: %w", got, sum, ErrInvalidSuperblock)
	}
	return nil
}

// readCompression reads which compression algorithms the image uses.
// Their configurations, which follow the superblock, aren't needed for
// decompression.
func (f *FS) readCompression(sb []byte) error {
	le := binary.LittleEndian
	u1 := le.Uint16(sb[84:])
	switch {
	case f.incompat&featureIncompatComprConfigs != 0:
		f.algs = u1
		if unknown := f.algs &^ allCompressAlgs; unknown != 0 {
			return fmt.Errorf("unsupported compression algorithms 0x%x: %w", unknown, ErrNotImplemented)
		}
	case u1 != 0 || f.incompat&featureIncompatZeroPadding != 0:
		// An image from before compression configurations stores the LZ4
		// sliding window size here.
		f.algs = 1 << compressLZ4
	}
	return nil
}

// readDevices reads the device table and assigns the readers to its
// devices.
func (f *FS) readDevices(sb []byte, readers []io.ReaderAt) error {
	le := binary.LittleEndian
	var n int
	if f.incompat&featureIncompatDeviceTable != 0 {
		n = int(le.Uint16(sb[86:]))
	}
	if len(readers) != 0 && len(readers) != n {
		return fmt.Errorf("%d extra devices given for %d in the image: %w", len(readers), n, ErrInvalid)
	}
	if n == 0 {
		return nil
	}
	// Use flattened mode when no extra device readers were supplied.
	f.flat = len(readers) == 0
	mask := uint32(1)
	for mask < uint32(n)+1 {
		mask <<= 1
	}
	f.deviceIDMask = uint16(mask - 1)
	pos := int64(le.Uint16(sb[88:])) * deviceSlotSize
	f.devices = make([]device, n)
	slot := make([]byte, deviceSlotSize)
	for i := range f.devices {
		if err := readFull(f.r, slot, pos); err != nil {
			return fmt.Errorf("reading device slot %d: %w", i, err)
		}
		d := &f.devices[i]
		d.blocks = uint64(le.Uint32(slot[64:]))
		d.uniaddr = uint64(le.Uint32(slot[68:]))
		if f.incompat&featureIncompat48Bit != 0 {
			d.blocks |= uint64(le.Uint16(slot[72:])) << 32
			d.uniaddr |= uint64(le.Uint16(slot[74:])) << 32
		}
		if len(readers) != 0 {
			d.r = readers[i]
		}
		pos += deviceSlotSize
	}
	return nil
}

// mapDevice returns the reader and position for the physical address pa
// on device id. With id 0, pa is on the image or on a device mapped into
// the image's unified address space. It works like Linux's erofs_map_dev,
// except that it is stricter with a flattened image:
//   - It rejects a device whose unified address is 0. Linux reads such a
//     device from the start of the image.
//   - It doesn't let a read go past the end of a device, whether the read
//     is on the device or at a unified address inside it. Linux reads on
//     into whatever follows the device in the image, and with id 0 it
//     doesn't look at the devices at all.
//
// Both cases return an error that says so.
func (f *FS) mapDevice(id uint16, pa uint64) (io.ReaderAt, uint64, error) {
	if id != 0 {
		if int(id) > len(f.devices) {
			return nil, 0, errCorrupt("device %d of %d", id, len(f.devices))
		}
		d := f.devices[id-1]
		if f.flat {
			r, err := f.flatDevice(id)
			if err != nil {
				return nil, 0, err
			}
			if pa >= uint64(r.end-r.start) {
				return nil, 0, errCorrupt("position %d is past the end of device %d, of %d blocks, in the flattened image", pa, id, d.blocks)
			}
			return r, uint64(r.start) + pa, nil
		}
		if d.r == nil {
			return nil, 0, fmt.Errorf("device %d: %w", id, ErrNoDevice)
		}
		return d.r, pa, nil
	}
	for i, d := range f.devices {
		if d.uniaddr == 0 {
			continue
		}
		start, length := d.uniaddr<<f.blkBits, d.blocks<<f.blkBits
		if pa >= start && pa-start < length {
			id := uint16(i + 1)
			if f.flat {
				// In a flattened image, pa is already the position in the
				// image reader. Reading it through the device's reader
				// still bounds the read to the device and reports
				// ErrNoDevice if the image ends early.
				r, err := f.flatDevice(id)
				if err != nil {
					return nil, 0, err
				}
				return r, pa, nil
			}
			if d.r == nil {
				return nil, 0, fmt.Errorf("device %d: %w", id, ErrNoDevice)
			}
			return d.r, pa - start, nil
		}
	}
	return f.r, pa, nil
}

// flatDevice returns a reader for extra device id in a flattened image.
func (f *FS) flatDevice(id uint16) (flatDevice, error) {
	d := f.devices[id-1]
	// A zero unified address leaves the device unmapped, although Linux
	// would read it from the start of the image.
	if d.uniaddr == 0 {
		return flatDevice{}, fmt.Errorf("device %d has no unified address, so it isn't in the flattened image; pass the devices with WithExtraDevices: %w", id, ErrNoDevice)
	}
	limit := uint64(math.MaxInt64) >> f.blkBits
	if d.uniaddr > limit || d.blocks > limit || d.blocks > limit-d.uniaddr {
		return flatDevice{}, errCorrupt("device %d of %d blocks from block %d", id, d.blocks, d.uniaddr)
	}
	start := int64(d.uniaddr << f.blkBits)
	return flatDevice{r: f.r, id: id, start: start, end: start + int64(d.blocks<<f.blkBits)}, nil
}

// flatDevice limits reads to an extra device's declared byte range within
// the image reader. It reports ErrNoDevice if the image reader ends before
// a read within that range completes.
type flatDevice struct {
	r          io.ReaderAt
	id         uint16
	start, end int64
}

func (d flatDevice) ReadAt(p []byte, off int64) (int, error) {
	if off < d.start || off > d.end || int64(len(p)) > d.end-off {
		return 0, errCorrupt("reading %d bytes at %d would go past the end of device %d in the flattened image", len(p), off, d.id)
	}
	n, err := d.r.ReadAt(p, off)
	if n < len(p) && (err == nil || err == io.EOF) {
		err = fmt.Errorf("the flattened image ends before the end of device %d: %w", d.id, ErrNoDevice)
	}
	return n, err
}

// blockSize returns the size of a block.
func (f *FS) blockSize() uint64 {
	return 1 << f.blkBits
}

// meta returns the reader for metadata: the metabox inode's data if
// inMetabox is set, or else the image.
func (f *FS) meta(inMetabox bool) (io.ReaderAt, error) {
	if !inMetabox {
		return f.r, nil
	}
	if f.incompat&featureIncompatMetabox == 0 {
		return nil, errCorrupt("a metabox nid without a metabox")
	}
	return &f.metabox, nil
}

// readFull reads len(b) bytes at off from r. The image must hold this
// data, so a short read means that the image is invalid.
func readFull(r io.ReaderAt, b []byte, off int64) error {
	if off < 0 {
		return errCorrupt("negative position %d", off)
	}
	// Any error other than io.EOF comes from the reader, so return it even
	// after a full read.
	n, err := r.ReadAt(b, off)
	if err != nil && err != io.EOF {
		return err
	}
	if n < len(b) {
		return errCorrupt("%d bytes at %d beyond the end", len(b), off)
	}
	return nil
}
