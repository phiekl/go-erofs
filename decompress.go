// SPDX-FileCopyrightText: 2008-2020 OPPO Mobile Comm Corp., Ltd.
// SPDX-FileCopyrightText: Huang Jianan <huangjianan@oppo.com>
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package erofs

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"sync"

	"pxy.se/go/compress/lzma"
	"pxy.se/go/compress/zstd"
)

// Decompression, ported from erofs-utils's lib/decompress.c.

// request is a pcluster to decompress (see z_erofs_decompress_req). in
// holds the pcluster, and out is filled with the start of its data. If
// partial is set, the data may continue past the end of out.
type request struct {
	in, out []byte
	alg     uint8
	partial bool
	// interlacedOffset is where the data starts within its block, for
	// compressInterlaced.
	interlacedOffset uint64
	blkBits          uint
	// zeroPadding is set for an image whose LZ4 data ends its pcluster.
	// In older images, the data starts the pcluster and may be followed by
	// anything.
	zeroPadding bool
}

// decompress fills req.out.
func decompress(req *request) error {
	in, out := req.in, req.out
	switch req.alg {
	case compressInterlaced:
		// The data is rotated within the pcluster: its end holds the data
		// up to the end of the extent's first block, and its start holds
		// the rest.
		if len(out) > len(in) {
			return errCorrupt("%d bytes of uncompressed data in %d", len(out), len(in))
		}
		bs := uint64(1) << req.blkBits
		first := bs - req.interlacedOffset&(bs-1)
		if first > uint64(len(in)) {
			return errCorrupt("interlaced pcluster of %d bytes", len(in))
		}
		n := copy(out, in[uint64(len(in))-first:])
		copy(out[n:], in)
		return nil
	case compressShifted:
		if len(out) > len(in) {
			return errCorrupt("%d bytes of uncompressed data in %d", len(out), len(in))
		}
		copy(out, in)
		return nil
	}

	// The compressed data ends the pcluster, preceded by zeros.
	margin := 0
	for margin < len(in) && in[margin] == 0 {
		margin++
	}
	if margin == len(in) {
		return errCorrupt("pcluster of zeros")
	}
	in = in[margin:]
	switch req.alg {
	case compressLZ4:
		return decodeLZ4(in, out, req.partial || !req.zeroPadding)
	case compressLZMA:
		return decodeMicroLZMA(in, out)
	case compressDeflate:
		return readAll(flate.NewReader(bytes.NewReader(in)), out, "deflate")
	case compressZstd:
		return decodeZstd(in, out)
	}
	return fmt.Errorf("compression algorithm %d: %w", req.alg, ErrNotImplemented)
}

// readAll fills out with what r decompresses. alg names the algorithm in
// errors.
func readAll(r io.Reader, out []byte, alg string) error {
	if _, err := io.ReadFull(r, out); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return errCorrupt("%s data shorter than %d bytes", alg, len(out))
		}
		return fmt.Errorf("%s: %w: %w", alg, ErrInvalid, err)
	}
	return nil
}

// decodeMicroLZMA decodes MicroLZMA. That is raw LZMA whose first byte,
// always 0 in the range coder's output, is replaced with the inverted
// properties byte. decodeMicroLZMA rebuilds a .lzma header from that byte
// and out's size, and restores the 0.
func decodeMicroLZMA(in, out []byte) error {
	var header [13]byte
	header[0] = ^in[0]
	binary.LittleEndian.PutUint32(header[1:], uint32(max(len(out), lzma.MinDictCap)))
	binary.LittleEndian.PutUint64(header[5:], uint64(len(out)))
	data := bytes.NewReader(in[1:])
	r, err := lzma.NewReader(io.MultiReader(bytes.NewReader(header[:]), bytes.NewReader([]byte{0}), data))
	if err != nil {
		return fmt.Errorf("lzma: %w: %w", ErrInvalid, err)
	}
	return readAll(r, out, "lzma")
}

// zstdDecoders holds zstd decoders for reuse, as each one takes up
// memory.
var zstdDecoders sync.Pool

func decodeZstd(in, out []byte) error {
	d, _ := zstdDecoders.Get().(*zstd.Decoder)
	if d == nil {
		var err error
		d, err = zstd.NewReader(nil, zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxWindow(pclusterMaxDSize))
		if err != nil {
			return err
		}
	}
	defer zstdDecoders.Put(d)
	if err := d.Reset(bytes.NewReader(in)); err != nil {
		return fmt.Errorf("zstd: %w: %w", ErrInvalid, err)
	}
	return readAll(d, out, "zstd")
}
