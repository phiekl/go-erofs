// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package erofs

import (
	"archive/tar"
	"bytes"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"pxy.se/go/erofs/internal/testtools"
)

// fuzzTree is a small tree with each kind of entry, for building the
// images that seed fuzzing.
func fuzzTree() []testEntry {
	t0 := time.Unix(1700000000, 0)
	text := []byte(strings.Repeat("some text, compressing well\n", 300))
	return []testEntry{
		{name: "d", typ: tar.TypeDir, mode: 0o755, mtime: t0},
		{name: "d/f", typ: tar.TypeReg, mode: 0o644, mtime: t0, data: text,
			xattrs: map[string]string{"user.a": "b", "trusted.c": "d"}},
		{name: "small", typ: tar.TypeReg, mode: 0o644, mtime: t0, data: []byte("hi\n")},
		{name: "l", typ: tar.TypeSymlink, mode: 0o777, mtime: t0, link: "d/f"},
		{name: "h", typ: tar.TypeLink, link: "small"},
		{name: "c", typ: tar.TypeChar, mode: 0o600, mtime: t0, major: 1, minor: 5},
	}
}

func FuzzOpen(f *testing.F) {
	if testtools.Have(f, mkfsName()) {
		for _, args := range [][]string{
			nil,
			{"--chunksize=4096"},
			{"-zlz4hc", "-Eztailpacking,fragments"},
			{"-zlzma", "-Elegacy-compress"},
			{"-zdeflate", "-C16384"},
			{"-zzstd", "-Efragments,dedupe"},
		} {
			// Leave out the checksum, which changes to the superblock
			// would break.
			img, _ := mkfs(f, fuzzTree(), false, append(args, "-Enosbcrc")...)
			data, err := os.ReadFile(img)
			if err != nil {
				f.Fatal(err)
			}
			f.Add(data)
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fsys, err := Open(bytes.NewReader(data))
		if err != nil {
			return
		}
		entries := 0
		_ = fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if entries++; entries > 1000 {
				return fs.SkipAll
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			switch {
			case info.Mode().IsRegular():
				file, err := fsys.Open(name)
				if err != nil {
					return nil
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(file, 1<<20))
				_, _ = file.(io.ReaderAt).ReadAt(make([]byte, 100), max(info.Size()-50, 0))
				_ = file.Close()
			case info.Mode()&fs.ModeSymlink != 0:
				_, _ = fsys.ReadLink(name)
				_, _ = fsys.Stat(name)
			}
			return nil
		})
	})
}

func FuzzLZ4(f *testing.F) {
	f.Add([]byte{0x40, 'a', 'b', 'c', 'd'}, 4, false)
	f.Add([]byte{0x1f, 'a', 1, 0, 255, 255, 0x10, 'z'}, 600, true)
	f.Fuzz(func(t *testing.T, in []byte, n int, partial bool) {
		if n < 0 || n > 1<<20 {
			return
		}
		_ = decodeLZ4(in, make([]byte, n), partial)
	})
}

func TestLZ4(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		partial bool
		ok      bool
	}{
		{"literals", "\x40abcd", "abcd", false, true},
		{"overlapping match", "\x25ab\x02\x00", "abababababa", false, true},
		{"long literals", "\xf0\x01" + strings.Repeat("x", 16), strings.Repeat("x", 16), false, true},
		{"long match", "\x1fa\x01\x00\x02\x00", strings.Repeat("a", 22), false, true},
		{"match then literals", "\x24ab\x02\x00\x10z", "abababababz", false, true},
		{"partial in a match", "\x1fa\x01\x00\x02\x00", "aaaaa", true, true},
		{"partial in literals", "\x40abcd", "ab", true, true},
		{"too long", "\x40abcd", "ab", false, false},
		{"too short", "\x40abcd", "abcde", false, false},
		{"offset 0", "\x14ab\x00\x00", "ababab", false, false},
		{"offset beyond", "\x14ab\x05\x00", "ababab", false, false},
		{"literals beyond", "\x50abcd", "abcde", false, false},
		{"offset cut", "\x14ab\x02", "ababab", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := make([]byte, len(tt.want))
			err := decodeLZ4([]byte(tt.in), out, tt.partial)
			if (err == nil) != tt.ok {
				t.Fatalf("error %v, want ok %v", err, tt.ok)
			}
			if tt.ok && string(out) != tt.want {
				t.Errorf("got %q, want %q", out, tt.want)
			}
		})
	}
}
