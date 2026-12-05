// SPDX-FileCopyrightText: 2017-2018 HUAWEI, Inc. <https://www.huawei.com/>
// SPDX-FileCopyrightText: 2021 Alibaba Cloud
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package erofs

// The on-disk format, as Linux's fs/erofs/erofs_fs.h defines it.

const (
	superOffset   = 1024
	superMagic    = 0xe0f5e1e2
	superBaseSize = 128
	superSlotSize = 16
	// superMaxSize is the size of a superblock with every known field: the
	// base size plus one extension slot (sb_extslots of 1).
	superMaxSize = 144

	minBlockBits = 9
	maxBlockBits = 16

	// islotBits is the size of an inode slot as a power of two. Nids count
	// inode slots.
	islotBits = 5

	compactInodeSize  = 32
	extendedInodeSize = 64

	direntSize = 12
	maxNameLen = 255

	xattrHeaderSize = 12
	xattrEntrySize  = 4

	deviceSlotSize = 128

	nullAddr = ^uint64(0)
	// nidMetaboxBit marks the nid of an inode stored in the metabox inode.
	nidMetaboxBit = 63
	nidMask       = 1<<nidMetaboxBit - 1
)

// Superblock feature bits.
const (
	featureCompatSuperChecksum    = 0x01
	featureCompatSharedXattrInBox = 0x08
	featureCompatPlainXattrPrefix = 0x10

	featureIncompatZeroPadding  = 0x0001
	featureIncompatComprConfigs = 0x0002
	featureIncompatBigPcluster  = 0x0002
	featureIncompatDeviceTable  = 0x0008
	featureIncompat48Bit        = 0x0080
	featureIncompatMetabox      = 0x0100
	featureIncompatAll          = featureIncompatMetabox<<1 - 1
)

// Inode i_format bits and data layouts.
const (
	inodeVersionMask  = 0x01
	inodeLayoutBit    = 1
	inodeLayoutMask   = 0x07
	inodeNlink1Bit    = 4 // non-directory compact inodes
	inodeDotOmitted   = 4 // directories
	inodeFormatAll    = 1<<(inodeNlink1Bit+1) - 1
	layoutFlatPlain   = 0
	layoutCompressed  = 1 // with full indexes
	layoutFlatInline  = 2
	layoutCompact     = 3 // compressed, with compact indexes
	layoutChunkBased  = 4
	layoutMax         = 5
	chunkBlkBitsMask  = 0x001f
	chunkIndexes      = 0x0020
	chunk48Bit        = 0x0040
	chunkFormatAll    = chunk48Bit<<1 - 1
	chunkIndexSize    = 8
	blockMapEntrySize = 4
)

// Directory entry file types.
const (
	_ = iota
	ftRegular
	ftDirectory
	ftCharDevice
	ftBlockDevice
	ftFIFO
	ftSocket
	ftSymlink
)

// Compression.
const (
	compressLZ4     = 0
	compressLZMA    = 1
	compressDeflate = 2
	compressZstd    = 3
	compressMax     = 4
	// Formats for uncompressed data within compressed files.
	compressShifted    = compressMax
	compressInterlaced = compressMax + 1

	allCompressAlgs = 1<<compressMax - 1

	pclusterMaxSize  = 1 << 20
	pclusterMaxDSize = 12 << 20

	adviseCompacted2B   = 0x0001
	adviseExtents       = 0x0001
	adviseBigPcluster1  = 0x0002
	adviseBigPcluster2  = 0x0004
	adviseInlinePcl     = 0x0008
	adviseInterlacedPcl = 0x0010
	adviseFragmentPcl   = 0x0020
	adviseExtRecszBit   = 1
	adviseExtRecszMask  = 0x3

	fragmentInodeBit = 7
	mapHeaderSize    = 8
	lclusterIndex    = 8

	lclusterPlain   = 0
	lclusterHead1   = 1
	lclusterNonhead = 2
	lclusterHead2   = 3

	liTypeMask   = 3
	liPartialRef = 1 << 15
	liHole       = 1 << 14
	liD0CblkCnt  = 1 << 11

	extentPlenPartial = 1 << 27
	extentPlenFmtBit  = 28
	extentPlenMask    = pclusterMaxSize<<1 - 1
	// The offsets of an extent record's fields.
	extentPstartLo = 4
	extentPstartHi = 8
	extentLstartLo = 12
	extentLstartHi = 16
)

// Standard xattr name prefixes, by their indexes.
var xattrPrefixes = [...]string{
	1: "user.",
	2: "system.posix_acl_access",
	3: "system.posix_acl_default",
	4: "trusted.",
	5: "lustre.",
	6: "security.",
}

const (
	xattrLongPrefix     = 0x80
	xattrLongPrefixMask = 0x7f
)
