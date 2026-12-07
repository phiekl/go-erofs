// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package erofs

import (
	"archive/tar"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"pxy.se/go/erofs/internal/testtools"
)

// testEntry is an entry in a tree that a test image is built from,
// through a tar archive or a directory.
type testEntry struct {
	name   string
	typ    byte
	mode   int64
	uid    int
	gid    int
	mtime  time.Time
	data   []byte
	link   string
	major  int64
	minor  int64
	xattrs map[string]string
}

// testTree returns the entries of a tree with files of every kind and of
// various sizes, with contents that compress well, badly, or are
// duplicated.
func testTree() []testEntry {
	rng := rand.New(rand.NewPCG(1, 2))
	random := func(n int) []byte {
		b := make([]byte, n)
		for i := range b {
			b[i] = byte(rng.Uint32())
		}
		return b
	}
	text := func(n int) []byte {
		var b bytes.Buffer
		for i := 0; b.Len() < n; i++ {
			fmt.Fprintf(&b, "line %d of some text, %d\n", i, rng.IntN(1000))
		}
		return b.Bytes()[:n]
	}
	mixed := func(n int) []byte {
		var b []byte
		for i := 0; len(b) < n; i++ {
			if i%2 == 0 {
				b = append(b, text(40000)...)
			} else {
				b = append(b, random(30000)...)
			}
		}
		return b[:n]
	}
	t0 := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	dup := text(100000)
	file := func(name string, data []byte) testEntry {
		return testEntry{name: name, typ: tar.TypeReg, mode: 0o644, mtime: t0, data: data}
	}
	ents := []testEntry{
		{name: "dir", typ: tar.TypeDir, mode: 0o755, mtime: t0.Add(time.Hour)},
		{name: "dir/sub", typ: tar.TypeDir, mode: 0o700, uid: 1000, gid: 1000, mtime: t0,
			xattrs: map[string]string{"security.selinux": "system_u:object_r:etc_t:s0"}},
		{name: "sticky", typ: tar.TypeDir, mode: 0o1777, mtime: t0},
		file("empty", nil),
		file("small", []byte("hello\n")),
		file("block", random(4096)),
		file("text", text(300000)),
		file("random", random(200000)),
		file("mixed", mixed(1<<20)),
		file("zeros", make([]byte, 256<<10)),
		file("dup1", dup),
		file("dup2", dup),
		// Parts of dup, which deduplication can take from dup's pclusters.
		file("dup-head", dup[:60000]),
		file("dup-tail", dup[3*4096+100:]),
		file("sparse", append(make([]byte, 1<<20), "end\n"...)),
		file("tail", text(3*4096+123)),
		file("dir/sub/deep", text(5000)),
		{name: "suid", typ: tar.TypeReg, mode: 0o4755, uid: 100000, gid: 70000, mtime: t0, data: text(100)},
		{name: "nano", typ: tar.TypeReg, mode: 0o600, mtime: time.Date(2001, 2, 3, 4, 5, 6, 123456789, time.UTC), data: text(10)},
		{name: "old", typ: tar.TypeReg, mode: 0o644, mtime: time.Unix(-100000, 0), data: text(10)},
		{name: "attrs", typ: tar.TypeReg, mode: 0o644, mtime: t0, data: text(500), xattrs: map[string]string{
			"user.a":                  "1",
			"user.empty":              "",
			"user.long.prefix.name.1": strings.Repeat("v", 300),
			"user.long.prefix.name.2": "w",
			"trusted.overlay.opaque":  "y",
		}},
		{name: "link", typ: tar.TypeSymlink, mode: 0o777, mtime: t0, link: "text"},
		{name: "abslink", typ: tar.TypeSymlink, mode: 0o777, mtime: t0, link: "/dir/sub"},
		{name: "longlink", typ: tar.TypeSymlink, mode: 0o777, mtime: t0, link: strings.Repeat("x/", 600) + "y"},
		{name: "hard", typ: tar.TypeLink, link: "text"},
		{name: "null", typ: tar.TypeChar, mode: 0o666, mtime: t0, major: 1, minor: 3},
		{name: "sda", typ: tar.TypeBlock, mode: 0o660, mtime: t0, major: 8, minor: 0},
		{name: "big", typ: tar.TypeBlock, mode: 0o660, mtime: t0, major: 259, minor: 70000},
		{name: "fifo", typ: tar.TypeFifo, mode: 0o644, mtime: t0},
		{name: "many", typ: tar.TypeDir, mode: 0o755, mtime: t0},
		{name: strings.Repeat("n", 255), typ: tar.TypeReg, mode: 0o644, mtime: t0, data: []byte("long name\n")},
	}
	for i := range 300 {
		ents = append(ents, file(fmt.Sprintf("many/entry-with-a-longer-name-%04d", i), text(rng.IntN(3000))))
	}
	return ents
}

// writeTar writes the entries as a tar archive.
func writeTar(t testing.TB, ents []testEntry, path string) {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range ents {
		h := &tar.Header{
			Name: e.name, Typeflag: e.typ, Mode: e.mode, Uid: e.uid, Gid: e.gid,
			ModTime: e.mtime, Size: int64(len(e.data)), Linkname: e.link,
			Devmajor: e.major, Devminor: e.minor, Format: tar.FormatPAX,
		}
		if e.typ == tar.TypeDir {
			h.Name += "/"
		}
		for k, v := range e.xattrs {
			if h.PAXRecords == nil {
				h.PAXRecords = map[string]string{}
			}
			h.PAXRecords["SCHILY.xattr."+k] = v
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeDir writes the entries to dir, as far as an unprivileged user can,
// and returns them as written: without devices, owned by the user, not
// setuid, and with only xattrs in the user namespace. On a system where it
// can't make FIFOs or xattrs, it leaves those out too.
func writeDir(t testing.TB, ents []testEntry, dir string) []testEntry {
	t.Helper()
	var written []testEntry
	var dirs []testEntry
	for _, e := range ents {
		p := filepath.Join(dir, e.name)
		var err error
		switch e.typ {
		case tar.TypeDir:
			err = os.Mkdir(p, 0o700)
			dirs = append(dirs, e)
		case tar.TypeReg:
			err = writeSparse(p, e.data)
		case tar.TypeSymlink:
			err = os.Symlink(e.link, p)
		case tar.TypeLink:
			err = os.Link(filepath.Join(dir, e.link), p)
		case tar.TypeFifo:
			err = mkfifo(p)
		default:
			continue
		}
		if errors.Is(err, errors.ErrUnsupported) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		e.uid, e.gid = os.Getuid(), os.Getgid()
		// Sandboxes refuse setuid.
		e.mode &^= 0o4000
		attrs := map[string]string{}
		for k, v := range e.xattrs {
			if strings.HasPrefix(k, "user.") {
				err := setxattr(p, k, []byte(v))
				if errors.Is(err, errors.ErrUnsupported) {
					break
				}
				if err != nil {
					t.Skipf("setting xattrs: %v", err)
				}
				attrs[k] = v
			}
		}
		e.xattrs = attrs
		if e.typ != tar.TypeSymlink && e.typ != tar.TypeLink && e.typ != tar.TypeDir {
			if err := os.Chmod(p, fs.FileMode(e.mode&0o777)|unixBits(e.mode)); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, e.mtime, e.mtime); err != nil {
				t.Fatal(err)
			}
		}
		written = append(written, e)
	}
	// Set directories' modes and mtimes after writing their entries, which
	// change their mtimes.
	for i := len(dirs) - 1; i >= 0; i-- {
		e := dirs[i]
		p := filepath.Join(dir, e.name)
		if err := os.Chmod(p, fs.FileMode(e.mode&0o777)|unixBits(e.mode)); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, e.mtime, e.mtime); err != nil {
			t.Fatal(err)
		}
	}
	return written
}

// writeSparse writes data to a new file at path, leaving holes where data
// has blocks of zeros.
func writeSparse(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	const bs = 4096
	for off := 0; off < len(data) && err == nil; off += bs {
		block := data[off:min(off+bs, len(data))]
		if !bytes.Equal(block, make([]byte, len(block))) {
			_, err = f.WriteAt(block, int64(off))
		}
	}
	if err == nil {
		err = f.Truncate(int64(len(data)))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// unixBits returns the setuid, setgid and sticky bits of mode as
// fs.FileMode bits.
func unixBits(mode int64) fs.FileMode {
	var m fs.FileMode
	if mode&0o4000 != 0 {
		m |= fs.ModeSetuid
	}
	if mode&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	if mode&0o1000 != 0 {
		m |= fs.ModeSticky
	}
	return m
}

// mkfsEnv is the environment variable that names the mkfs.erofs to test
// with, instead of the one in PATH.
const mkfsEnv = "EROFS_MKFS"

// mkfsName returns the mkfs.erofs that mkfsEnv names, or the one in PATH.
func mkfsName() string {
	if cmd := os.Getenv(mkfsEnv); cmd != "" {
		return cmd
	}
	return "mkfs.erofs"
}

// mkfsCommand returns the mkfs.erofs to build images with. It skips the
// test if there is none.
func mkfsCommand(t testing.TB) string {
	t.Helper()
	cmd := mkfsName()
	testtools.Need(t, cmd)
	return cmd
}

// hintsCrash reports whether mkfs.erofs crashes on --compress-hints
// lines that name an algorithm, as erofs-utils 1.9 to 1.9.4 do.
func hintsCrash(t testing.TB) bool {
	t.Helper()
	dir := t.TempDir()
	hints := filepath.Join(dir, "hints")
	if err := os.WriteFile(hints, []byte("4096 0 ^x$\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "tree"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(mkfsCommand(t), "--quiet", "-zdeflate", "--compress-hints="+hints,
		filepath.Join(dir, "image.erofs"), filepath.Join(dir, "tree"))
	var exit *exec.ExitError
	// ExitCode is -1 for a process killed by a signal.
	return errors.As(cmd.Run(), &exit) && exit.ExitCode() == -1
}

// mkfsVersion returns the version of mkfs.erofs, such as [1 9 4].
func mkfsVersion(t testing.TB) []int {
	t.Helper()
	out, err := exec.Command(mkfsCommand(t), "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("mkfs.erofs --version: %v\n%s", err, out)
	}
	m := regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`).FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("no version in %q", out)
	}
	var v []int
	for _, s := range m[1:] {
		n, _ := strconv.Atoi(s)
		v = append(v, n)
	}
	return v
}

// mkfs builds an image of the entries with mkfs.erofs and args, from a tar
// archive, or from a directory if fromDir is set. It returns the image's
// path and the entries as written.
func mkfs(t testing.TB, ents []testEntry, fromDir bool, args ...string) (string, []testEntry) {
	t.Helper()
	mkfsCmd := mkfsCommand(t)
	dir := t.TempDir()
	img := filepath.Join(dir, "image.erofs")
	var src string
	if fromDir {
		src = filepath.Join(dir, "tree")
		if err := os.Mkdir(src, 0o755); err != nil {
			t.Fatal(err)
		}
		ents = writeDir(t, ents, src)
		args = append([]string{"--quiet"}, args...)
	} else {
		src = filepath.Join(dir, "tree.tar")
		writeTar(t, ents, src)
		args = append([]string{"--quiet", "--tar=f"}, args...)
	}
	args = append(args, img, src)
	if out, err := exec.Command(mkfsCmd, args...).CombinedOutput(); err != nil {
		t.Fatalf("mkfs.erofs %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return img, ents
}

// openImage opens the image at path. The image is closed when the test
// ends.
func openImage(t testing.TB, path string, opts ...OpenOpt) *FS {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	fsys, err := Open(f, opts...)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return fsys
}

// checkTree checks that fsys holds the entries, as tar would extract
// them. If coarseMtimes is set, mtimes are checked only to the second, and
// not at all before 1970, which is how mkfs.erofs 1.9 records them with
// -E48bit.
func checkTree(t *testing.T, fsys *FS, ents []testEntry, coarseMtimes bool) {
	t.Helper()
	byName := map[string]testEntry{}
	// inos maps the files' contents to their nids.
	inos := map[string]uint64{}
	links := map[string]int{}
	for _, e := range ents {
		if e.typ == tar.TypeLink {
			links[e.link]++
			links[e.name] = links[e.link]
			name := e.name
			e = byName[e.link]
			e.name = name
		}
		byName[e.name] = e
	}
	seen := map[string]bool{}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		seen[name] = true
		want, ok := byName[name]
		if !ok {
			t.Errorf("%s: not in the tree", name)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		st := info.Sys().(*Stat)
		wantMode := fs.FileMode(want.mode & 0o777)
		switch want.typ {
		case tar.TypeDir:
			wantMode |= fs.ModeDir
		case tar.TypeSymlink:
			wantMode |= fs.ModeSymlink
		case tar.TypeChar:
			wantMode |= fs.ModeDevice | fs.ModeCharDevice
		case tar.TypeBlock:
			wantMode |= fs.ModeDevice
		case tar.TypeFifo:
			wantMode |= fs.ModeNamedPipe
		}
		if want.mode&0o4000 != 0 {
			wantMode |= fs.ModeSetuid
		}
		if want.mode&0o1000 != 0 {
			wantMode |= fs.ModeSticky
		}
		if info.Mode() != wantMode || d.Type() != wantMode.Type() {
			t.Errorf("%s: mode %v, entry type %v, want %v", name, info.Mode(), d.Type(), wantMode)
		}
		if int(st.UID) != want.uid || int(st.GID) != want.gid {
			t.Errorf("%s: owner %d:%d, want %d:%d", name, st.UID, st.GID, want.uid, want.gid)
		}
		mtime, wantMtime := info.ModTime(), want.mtime
		if coarseMtimes {
			mtime, wantMtime = mtime.Truncate(time.Second), wantMtime.Truncate(time.Second)
		}
		switch {
		case want.typ == tar.TypeSymlink && want.uid == os.Getuid():
			// writeDir doesn't set symlinks' mtimes.
		case coarseMtimes && wantMtime.Unix() < 0:
		case !mtime.Equal(wantMtime):
			t.Errorf("%s: mtime %v, want %v", name, info.ModTime(), want.mtime)
		}
		if len(st.Xattrs) != len(want.xattrs) {
			t.Errorf("%s: xattrs %q, want %q", name, st.Xattrs, want.xattrs)
		}
		for k, v := range want.xattrs {
			if got, ok := st.Xattrs[k]; !ok || got != v {
				t.Errorf("%s: xattr %s %q, want %q", name, k, got, v)
			}
		}
		switch want.typ {
		case tar.TypeReg:
			if n := links[name] + 1; int(st.Nlink) != n {
				t.Errorf("%s: %d links, want %d", name, st.Nlink, n)
			}
			key := string(want.data)
			if inos[key] == 0 {
				inos[key] = st.Ino
			}
			if (name == "hard" || name == "text") && inos[key] != st.Ino {
				t.Errorf("%s: inode %d, not that of its hard link, %d", name, st.Ino, inos[key])
			}
			data, err := fsys.ReadFile(name)
			if err != nil {
				t.Errorf("%s: %v", name, err)
			} else if !bytes.Equal(data, want.data) {
				t.Errorf("%s: %d bytes read differ from %d", name, len(data), len(want.data))
			}
			checkReadAt(t, fsys, name, want.data)
		case tar.TypeSymlink:
			target, err := fsys.ReadLink(name)
			if err != nil || target != want.link {
				t.Errorf("%s: target %.20q, %v, want %.20q", name, target, err, want.link)
			}
		case tar.TypeChar, tar.TypeBlock:
			major := st.Rdev>>8&0xfff | st.Rdev>>32&^0xfff
			minor := st.Rdev&0xff | st.Rdev>>12&^0xff
			if int64(major) != want.major || int64(minor) != want.minor {
				t.Errorf("%s: device %d:%d, want %d:%d", name, major, minor, want.major, want.minor)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for name := range byName {
		if !seen[name] {
			t.Errorf("%s: missing", name)
		}
	}
}

// checkReadAt checks reads of the file at name at offsets throughout it,
// going backwards, so that each extent is decompressed for a read from
// its middle.
func checkReadAt(t *testing.T, fsys *FS, name string, data []byte) {
	t.Helper()
	f, err := fsys.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ra := f.(io.ReaderAt)
	step := max(len(data)/7, 1)
	for off := len(data) - 1; off >= 0; off -= step {
		buf := make([]byte, 5000)
		n := min(len(buf), len(data)-off)
		got, err := ra.ReadAt(buf, int64(off))
		if got != n || (err == io.EOF) != (n < len(buf)) || !bytes.Equal(buf[:got], data[off:off+n]) {
			t.Errorf("%s: ReadAt at %d read %d bytes, %v, want %d", name, off, got, err, n)
			return
		}
	}
}

// configs are the mkfs.erofs arguments of the images tested, each for a
// layout or feature of the format. Images built with mkfs.erofs 1.9,
// which no longer keeps mtimes exact, have their mtimes checked only to
// the second.
var configs = []struct {
	name string
	args []string
	// dirOnly is set for an image that mkfs.erofs 1.8.6 can't build
	// correctly from a tar archive.
	dirOnly bool
	// hints, if set, are given with --compress-hints.
	hints string
	// version, if set, is the version of mkfs.erofs needed.
	version []int
}{
	{"plain", nil, false, "", nil},
	{"noinline", []string{"-E^inline_data"}, false, "", nil},
	{"extended inodes", []string{"-Eforce-inode-extended"}, false, "", nil},
	{"block 1024", []string{"-b1024"}, false, "", nil},
	{"chunks", []string{"--chunksize=8192"}, false, "", nil},
	{"chunk block map", []string{"--chunksize=4096", "-Eforce-inode-blockmap"}, false, "", nil},
	{"chunk indexes", []string{"--chunksize=65536", "-Eforce-chunk-indexes"}, false, "", nil},
	{"xattr prefix", []string{"--xattr-prefix=user.long.prefix.", "-Exattr-name-filter"}, true, "", nil},
	{"lz4", []string{"-zlz4"}, false, "", nil},
	{"lz4hc", []string{"-zlz4hc"}, false, "", nil},
	{"lzma", []string{"-zlzma"}, false, "", nil},
	{"deflate", []string{"-zdeflate"}, false, "", nil},
	{"zstd", []string{"-zzstd"}, false, "", nil},
	{"lz4 legacy", []string{"-zlz4", "-Elegacy-compress"}, false, "", nil},
	{"lzma legacy", []string{"-zlzma", "-Elegacy-compress", "-C65536"}, false, "", nil},
	{"lz4hc big pclusters", []string{"-zlz4hc", "-C65536"}, false, "", nil},
	{"lzma big pclusters", []string{"-zlzma,level=6", "-C1048576"}, false, "", nil},
	{"deflate big pclusters", []string{"-zdeflate", "-C16384"}, false, "", nil},
	{"zstd big pclusters", []string{"-zzstd", "-C262144"}, false, "", nil},
	{"lz4 block 1024", []string{"-zlz4hc", "-b1024", "-C8192"}, false, "", nil},
	{"lz4 block 2048 legacy", []string{"-zlz4", "-b2048", "-Elegacy-compress"}, false, "", nil},
	{"ztailpacking", []string{"-zlz4hc", "-Eztailpacking"}, false, "", nil},
	{"ztailpacking lzma", []string{"-zlzma", "-C65536", "-Eztailpacking"}, false, "", nil},
	{"fragments", []string{"-zlz4hc", "-Efragments"}, false, "", nil},
	{"fragments big", []string{"-zlzma", "-C65536", "-Efragments"}, false, "", nil},
	{"all fragments", []string{"-zlz4hc", "-Eall-fragments"}, true, "", nil},
	{"all fragments lzma", []string{"-zlzma", "-C65536", "-Eall-fragments"}, true, "", nil},
	{"dedupe", []string{"-zlz4hc", "-C65536", "-Ededupe"}, false, "", nil},
	{"dedupe fragments", []string{"-zlzma", "-C65536", "-Ededupe,fragments"}, false, "", nil},
	{"fragments xattr prefix", []string{"-zlz4", "-Efragments", "--xattr-prefix=user.long.prefix."}, true, "", nil},
	{"everything", []string{"-zlzma", "-C131072", "-Eztailpacking,fragments,dedupe", "-b2048"}, false, "", nil},
	{"two algorithms", []string{"-zlz4hc:lzma", "-C65536"}, false, "65536 1 ^text$\n16384 1 ^many/.*\n4096 0 ^mixed$\n", nil},
	{"two algorithms legacy", []string{"-zzstd:deflate", "-Elegacy-compress"}, false, "16384 1 ^(text|dup.*)$\n", nil},
	{"legacy everything", []string{"-zlz4hc", "-C131072", "-Elegacy-compress,ztailpacking,fragments,dedupe"}, false, "", nil},
	{"48bit", []string{"-E48bit"}, false, "", []int{1, 9}},
	{"48bit compressed", []string{"-zdeflate", "-E48bit"}, false, "", []int{1, 9}},
	{"48bit big pclusters", []string{"-zdeflate", "-C65536", "-E48bit,ztailpacking,fragments"}, false, "", []int{1, 9}},
	{"48bit dedupe", []string{"-zdeflate", "-C65536", "-E48bit,dedupe"}, false, "", []int{1, 9}},
	{"48bit chunks", []string{"-E48bit", "--chunksize=8192"}, false, "", []int{1, 9}},
	{"dot omitted", []string{"-Edot-omitted"}, false, "", []int{1, 9}},
	{"metabox", []string{"-zdeflate", "-m4096"}, false, "", []int{1, 9}},
	{"metabox big", []string{"-zdeflate", "-C65536", "-m16384", "-Efragments,ztailpacking"}, false, "", []int{1, 9}},
	{"metabox uncompressed", []string{"-m4096"}, false, "", []int{1, 9}},
	{"metabox xattr prefix", []string{"-zdeflate", "-m4096", "--xattr-prefix=user.long.prefix."}, true, "", []int{1, 9}},
	{"metadata zone", []string{"--MZ"}, false, "", []int{1, 9}},
	{"plain xattr prefixes", []string{"-zdeflate", "-Efragments,plain-xattr-prefixes", "--xattr-prefix=user.long.prefix."}, true, "", []int{1, 9}},
}

func TestImages(t *testing.T) {
	for _, fromDir := range []bool{false, true} {
		for _, c := range configs {
			if c.dirOnly && !fromDir {
				continue
			}
			name := c.name
			if fromDir {
				name += " from dir"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if c.version != nil && slices.Compare(mkfsVersion(t), c.version) < 0 {
					t.Skipf("mkfs.erofs older than %v", c.version)
				}
				args := c.args
				if c.hints != "" && hintsCrash(t) {
					t.Skip("mkfs.erofs crashes on --compress-hints with algorithms")
				}
				if c.hints != "" {
					hints := filepath.Join(t.TempDir(), "hints")
					if err := os.WriteFile(hints, []byte(c.hints), 0o644); err != nil {
						t.Fatal(err)
					}
					args = append(args, "--compress-hints="+hints)
				}
				img, ents := mkfs(t, testTree(), fromDir, args...)
				checkTree(t, openImage(t, img), ents, c.version != nil)
			})
		}
	}
}

func TestFSTest(t *testing.T) {
	// Leave out the dangling symlink, which fstest treats as an error.
	var ents []testEntry
	for _, e := range testTree() {
		if e.name != "longlink" {
			ents = append(ents, e)
		}
	}
	for _, c := range configs {
		if c.name != "plain" && c.name != "everything" {
			continue
		}
		t.Run(c.name, func(t *testing.T) {
			img, _ := mkfs(t, ents, false, c.args...)
			fsys := openImage(t, img)
			if err := fstest.TestFS(fsys, "text", "dir/sub/deep", "many/entry-with-a-longer-name-0299"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSymlinkDirectoryComponents(t *testing.T) {
	ents := []testEntry{
		{name: "file", typ: tar.TypeReg, mode: 0o644},
		{name: "dir", typ: tar.TypeDir, mode: 0o755},
		{name: "parent", typ: tar.TypeSymlink, mode: 0o777, link: "file/.."},
		{name: "dot", typ: tar.TypeSymlink, mode: 0o777, link: "file/."},
		{name: "slash", typ: tar.TypeSymlink, mode: 0o777, link: "file/"},
		{name: "valid", typ: tar.TypeSymlink, mode: 0o777, link: "dir/../file"},
	}
	img, _ := mkfs(t, ents, false)
	fsys := openImage(t, img)
	for _, name := range []string{"parent", "dot", "slash"} {
		if _, err := fsys.Stat(name); !errors.Is(err, ErrNotDirectory) {
			t.Errorf("Stat(%q): %v, want %v", name, err, ErrNotDirectory)
		}
	}
	if info, err := fsys.Stat("valid"); err != nil || !info.Mode().IsRegular() {
		t.Errorf("Stat(valid): %v, %v, want a regular file", info, err)
	}
}

func TestDirEntryOpen(t *testing.T) {
	const (
		dir  = "dir-\xff"
		file = "file-\xfe"
		link = "link-\xfd"
	)
	ents := []testEntry{
		{name: dir, typ: tar.TypeDir, mode: 0o755},
		{name: dir + "/" + file, typ: tar.TypeReg, mode: 0o644, data: []byte("data")},
		{name: dir + "/" + link, typ: tar.TypeSymlink, mode: 0o777, link: file},
	}
	img, _ := mkfs(t, ents, true)
	fsys := openImage(t, img)
	if _, err := fsys.Open(dir); !errors.Is(err, ErrInvalid) {
		t.Errorf("Open(%q): %v, want %v", dir, err, ErrInvalid)
	}
	// open opens each of d's entries through its DirEntry.
	open := func(d fs.ReadDirFile) map[string]fs.File {
		t.Helper()
		children, err := d.ReadDir(-1)
		if err != nil {
			t.Fatal(err)
		}
		files := map[string]fs.File{}
		for _, c := range children {
			f, err := c.(*DirEntry).Open()
			if err != nil {
				t.Fatalf("Open(%q): %v", c.Name(), err)
			}
			t.Cleanup(func() { _ = f.Close() })
			files[c.Name()] = f
		}
		return files
	}
	root, err := fsys.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	d, ok := open(root.(fs.ReadDirFile))[dir].(fs.ReadDirFile)
	if !ok {
		t.Fatalf("%q is not a directory", dir)
	}
	files := open(d)
	for name, want := range map[string]string{file: "data", link: file} {
		f, ok := files[name]
		if !ok {
			t.Errorf("no entry %q", name)
			continue
		}
		got, err := io.ReadAll(f)
		if err != nil || string(got) != want {
			t.Errorf("reading %q: %q, %v, want %q", name, got, err, want)
		}
	}
}

func TestDirEntryCorruptName(t *testing.T) {
	for _, c := range []byte{'/', 0} {
		// "c" comes after it, since a block's last name may end at a
		// zero.
		ents := []testEntry{
			{name: "a-b", typ: tar.TypeReg, mode: 0o644},
			{name: "c", typ: tar.TypeReg, mode: 0o644},
		}
		// The directory may be in the superblock's block, so leave out
		// the checksum.
		img, _ := mkfs(t, ents, false, "-Enosbcrc")
		data, err := os.ReadFile(img)
		if err != nil {
			t.Fatal(err)
		}
		i := bytes.Index(data, []byte("a-b"))
		if i < 0 || bytes.Count(data, []byte("a-b")) != 1 {
			t.Fatal("name not found once in the image")
		}
		data[i+1] = c
		fsys, err := Open(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fsys.ReadDir("."); !errors.Is(err, ErrInvalid) {
			t.Errorf("ReadDir of a name with %q: %v, want %v", c, err, ErrInvalid)
		}
	}
}

func TestDirEntryUnknownType(t *testing.T) {
	ents := []testEntry{
		{name: "d", typ: tar.TypeDir, mode: 0o755},
		{name: "d/f", typ: tar.TypeReg, mode: 0o644},
	}
	img, _ := mkfs(t, ents, false, "-Enosbcrc")
	data, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := Open(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	root, err := ds.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	// Find d's entry in the root by its nid and type. It follows the
	// root's "..", which has the root's nid, unlike d's own ".", which is
	// first in its block.
	var de []byte
	for _, e := range root {
		if e.Name() == "d" {
			de = binary.LittleEndian.AppendUint64(nil, e.(*DirEntry).e.nid)
		}
	}
	i := -1
	for j := 0; j+12 <= len(data); j += 4 {
		if j >= 12 && bytes.Equal(data[j:j+8], de) && data[j+10] == ftDirectory &&
			binary.LittleEndian.Uint64(data[j-12:]) == ds.rootNid {
			if i >= 0 {
				t.Fatal("entry of d found twice")
			}
			i = j
		}
	}
	if i < 0 {
		t.Fatal("entry of d not found")
	}
	for _, ft := range []byte{0, ftSymlink + 2} {
		data[i+10] = ft
		fsys, err := Open(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		var walked []string
		err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			walked = append(walked, p)
			return err
		})
		if want := []string{".", "d", "d/f"}; err != nil || !slices.Equal(walked, want) {
			t.Errorf("WalkDir of d of type %d: %q, %v; want %q", ft, walked, err, want)
		}
		ents, err := fsys.ReadDir(".")
		if err != nil {
			t.Fatal(err)
		}
		if d := ents[0]; d.Name() != "d" || !d.IsDir() || d.Type() != fs.ModeDir {
			t.Errorf("entry of type %d: %v", ft, d)
		}
	}
}

// TestReadDirPassingError tests that when the inode of an entry of an
// unknown type can't be read, ReadDir still returns the entries before it,
// and that a File's ReadDir returns that entry once the inode can be read.
func TestReadDirPassingError(t *testing.T) {
	ents := []testEntry{
		{name: "a", typ: tar.TypeReg, mode: 0o644},
		{name: "z", typ: tar.TypeReg, mode: 0o644},
	}
	img, _ := mkfs(t, ents, false, "-Enosbcrc")
	data, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	r := &flakyReader{r: bytes.NewReader(data)}
	fsys, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	root, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != 2 {
		t.Fatalf("root entries: %v", root)
	}
	// Give z's entry, which follows a's, an unknown type.
	nids := []uint64{root[0].(*DirEntry).e.nid, root[1].(*DirEntry).e.nid}
	le := binary.LittleEndian
	i := -1
	for j := 0; j+24 <= len(data); j += 4 {
		if le.Uint64(data[j:]) == nids[0] && le.Uint64(data[j+12:]) == nids[1] && data[j+22] == ftRegular {
			if i >= 0 {
				t.Fatal("entry of z found twice")
			}
			i = j + 12
		}
	}
	if i < 0 {
		t.Fatal("entry of z not found")
	}
	data[i+10] = 0
	r.lo = int64(fsys.metaBlkAddr<<fsys.blkBits + nids[1]<<islotBits)
	r.hi = r.lo + compactInodeSize
	names := func(ents []fs.DirEntry) []string {
		var s []string
		for _, e := range ents {
			s = append(s, e.Name())
		}
		return s
	}

	r.fail = true
	got, err := fsys.ReadDir(".")
	if !errors.Is(err, errFlaky) || !slices.Equal(names(got), []string{"a"}) {
		t.Errorf("FS.ReadDir: %q, %v; want [a], %v", names(got), err, errFlaky)
	}
	for _, n := range []int{1, 0} {
		r.fail = true
		f, err := fsys.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		d := f.(fs.ReadDirFile)
		// ReadDir(1) stops before z, but ReadDir(0) reaches it.
		var wantErr error
		if n == 0 {
			wantErr = errFlaky
		}
		got, err := d.ReadDir(n)
		if !errors.Is(err, wantErr) || !slices.Equal(names(got), []string{"a"}) {
			t.Errorf("ReadDir(%d): %q, %v; want [a], %v", n, names(got), err, wantErr)
		}
		if n == 1 {
			got, err = d.ReadDir(n)
			if !errors.Is(err, errFlaky) || len(got) != 0 {
				t.Errorf("ReadDir(%d) of z: %q, %v; want [], %v", n, names(got), err, errFlaky)
			}
		}
		r.fail = false
		got, err = d.ReadDir(n)
		if err != nil || len(got) != 1 || got[0].Name() != "z" || got[0].Type() != 0 {
			t.Errorf("ReadDir(%d) after the error: %v, %v; want [z], nil", n, got, err)
		}
		if n == 1 {
			if got, err := d.ReadDir(n); err != io.EOF {
				t.Errorf("ReadDir(%d) at the end: %v, %v; want %v", n, got, err, io.EOF)
			}
		}
		if f.(*file).ents != nil {
			t.Errorf("ReadDir(%d) still holds the entries after returning them all", n)
		}
		f.Close()
	}
}

func TestExtraDevice(t *testing.T) {
	mkfsCmd := mkfsCommand(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "tree")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	ents := writeDir(t, testTree(), src)
	img, blob := filepath.Join(dir, "image.erofs"), filepath.Join(dir, "blob")
	// mkfs.erofs doesn't create the blob file itself.
	if err := os.WriteFile(blob, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(mkfsCmd, "--quiet", "--chunksize=8192", "--blobdev="+blob, img, src).CombinedOutput(); err != nil {
		t.Fatalf("mkfs.erofs: %v\n%s", err, out)
	}

	fsys := openImage(t, img)
	if _, err := fsys.ReadFile("text"); !errors.Is(err, ErrNoDevice) {
		t.Errorf("reading without the device: %v, want %v", err, ErrNoDevice)
	}
	if _, err := Open(fsys.r, WithExtraDevices(fsys.r, fsys.r)); err == nil {
		t.Error("opening with two devices of one succeeded")
	}
	if _, err := openImage(t, img, WithExtraDevices(nil)).ReadFile("text"); !errors.Is(err, ErrNoDevice) {
		t.Errorf("reading with a nil device: %v, want %v", err, ErrNoDevice)
	}

	b, err := os.Open(blob)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	checkTree(t, openImage(t, img, WithExtraDevices(b)), ents, false)

	// In a flattened image, the blob is in the image starting at the block
	// of its unified address. Linux reads it there when the device isn't
	// given.
	d := fsys.devices[0]
	if d.uniaddr == 0 {
		t.Fatal("mkfs.erofs gave the blob no unified address")
	}
	flat := make([]byte, d.uniaddr<<fsys.blkBits)
	imgData, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	if len(imgData) > len(flat) {
		t.Fatalf("image of %d bytes past the blob at %d", len(imgData), len(flat))
	}
	copy(flat, imgData)
	blobData, err := os.ReadFile(blob)
	if err != nil {
		t.Fatal(err)
	}
	flat = append(flat, blobData...)
	flatPath := filepath.Join(dir, "flat.erofs")
	if err := os.WriteFile(flatPath, flat, 0o644); err != nil {
		t.Fatal(err)
	}
	checkTree(t, openImage(t, flatPath), ents, false)
}

// TestUnifiedAddress tests reads at image addresses that a device is
// mapped to. mkfs.erofs doesn't write such images for a blob.
func TestUnifiedAddress(t *testing.T) {
	const blkBits = 12
	image := bytes.Repeat([]byte{1}, 3<<blkBits)
	buf := make([]byte, 1<<blkBits)
	for _, c := range []struct {
		name    string
		flat    bool
		dev     io.ReaderAt
		uniaddr uint64
		id      uint16
		pa      uint64
		want    error
	}{
		// The device has 4 blocks from block 2, and the image holds one
		// of them.
		{"flat in the image", true, nil, 2, 0, 2 << blkBits, nil},
		{"flat past the image", true, nil, 2, 0, 3 << blkBits, ErrNoDevice},
		{"flat device in the image", true, nil, 2, 1, 0, nil},
		{"flat device past the image", true, nil, 2, 1, 1 << blkBits, ErrNoDevice},
		{"flat past the device", true, nil, 2, 1, 4 << blkBits, ErrInvalid},
		{"flat across the device's end", true, nil, 2, 1, 3<<blkBits + 2048, ErrInvalid},
		{"flat without a unified address", true, nil, 0, 1, 0, ErrNoDevice},
		{"nil device", false, nil, 2, 0, 2 << blkBits, ErrNoDevice},
		{"nil device of id", false, nil, 2, 1, 0, ErrNoDevice},
		{"device", false, bytes.NewReader(make([]byte, 4<<blkBits)), 2, 0, 3 << blkBits, nil},
	} {
		f := &FS{
			r:       bytes.NewReader(image),
			blkBits: blkBits,
			devices: []device{{r: c.dev, blocks: 4, uniaddr: c.uniaddr}},
			flat:    c.flat,
		}
		r, pa, err := f.mapDevice(c.id, c.pa)
		if err == nil {
			err = readFull(r, buf, int64(pa))
		}
		if !errors.Is(err, c.want) || (c.want == nil && err != nil) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// TestExtentFormats tests extent records whose format names no known
// algorithm. Linux refuses to read them, rather than reading them as
// uncompressed data.
func TestExtentFormats(t *testing.T) {
	le := binary.LittleEndian
	for _, format := range []uint32{5, 6, 7} {
		img := make([]byte, 2<<12)
		// The map header follows a 32-byte compact inode at 0, with one
		// 16-byte extent record.
		le.PutUint32(img[32:], 1)
		le.PutUint16(img[36:], adviseExtents|2<<1)
		// The record maps 4096 bytes from offset 0 to block 1.
		le.PutUint32(img[48:], format<<28|4096)
		le.PutUint32(img[52:], 4096)
		copy(img[4096:], bytes.Repeat([]byte("raw!"), 1024))
		r := bytes.NewReader(img)
		f := &FS{r: r, blkBits: 12, algs: 1 << compressLZ4}
		vi := &inode{fsys: f, meta: r, isize: 32, layout: layoutCompressed, size: 4096, mode: modeRegular}
		b := make([]byte, 8)
		if n, err := (&dataReader{vi: vi}).ReadAt(b, 0); !errors.Is(err, ErrNotImplemented) {
			t.Errorf("format %d: read %q, %v, want %v", format, b[:n], err, ErrNotImplemented)
		}
	}
}

// TestFragmentWithoutPacked tests that a fragment of the inode of nid 0,
// in an image without a packed inode, reports that there is no packed
// inode, rather than taking the inode for the packed inode.
func TestFragmentWithoutPacked(t *testing.T) {
	le := binary.LittleEndian
	img := make([]byte, 1<<12)
	// The map header follows a 32-byte compact inode at 0, with one 16-byte
	// extent record, the last, which maps the file to a fragment.
	le.PutUint32(img[32:], 1)
	le.PutUint16(img[36:], adviseExtents|adviseFragmentPcl|2<<1)
	r := bytes.NewReader(img)
	f := &FS{r: r, blkBits: 12, algs: 1 << compressLZ4}
	f.packed = sharedData{fsys: f, what: "packed inode"}
	vi := &inode{fsys: f, meta: r, isize: 32, layout: layoutCompressed, size: 4096, mode: modeRegular}
	b := make([]byte, 8)
	if _, err := (&dataReader{vi: vi}).ReadAt(b, 0); err == nil || !strings.Contains(err.Error(), "no packed inode") {
		t.Errorf("read: %v, want no packed inode", err)
	}
}

// flakyReader fails reads between lo and hi while fail is set.
type flakyReader struct {
	r      io.ReaderAt
	lo, hi int64
	fail   bool
}

var errFlaky = errors.New("passing read error")

func (r *flakyReader) ReadAt(p []byte, off int64) (int, error) {
	if r.fail && off < r.hi && off+int64(len(p)) > r.lo {
		return 0, errFlaky
	}
	return r.r.ReadAt(p, off)
}

// TestPassingErrors tests that a temporary reader error while loading the
// packed inode, and the long xattr prefixes in it, doesn't stick once the
// reader recovers.
func TestPassingErrors(t *testing.T) {
	img, ents := mkfs(t, testTree(), true, "-zlz4", "-Efragments", "--xattr-prefix=user.long.prefix.")
	if !slices.ContainsFunc(ents, func(e testEntry) bool { return len(e.xattrs) > 0 }) {
		t.Skip("no xattrs to make on this system")
	}
	b, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	r := &flakyReader{r: bytes.NewReader(b)}
	fsys, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	if fsys.packedNid == 0 || fsys.prefixCount == 0 || fsys.compat&featureCompatPlainXattrPrefix != 0 {
		t.Fatalf("packed nid %d, %d long prefixes, compat 0x%x: not of prefixes in the packed inode", fsys.packedNid, fsys.prefixCount, fsys.compat)
	}
	r.lo = int64(fsys.metaBlkAddr<<fsys.blkBits + fsys.packedNid<<islotBits)
	r.hi = r.lo + compactInodeSize
	r.fail = true
	if _, err := fsys.Stat("attrs"); !errors.Is(err, errFlaky) {
		t.Errorf("Stat while the packed inode fails: %v, want %v", err, errFlaky)
	}
	if _, err := fsys.ReadFile("text"); !errors.Is(err, errFlaky) {
		t.Errorf("ReadFile while the packed inode fails: %v, want %v", err, errFlaky)
	}
	r.fail = false
	checkTree(t, fsys, ents, false)
}

// TestMetaboxNidZeroPrefixes tests that long xattr prefixes are read from
// a metabox inode with nid 0, as with any other nid.
func TestMetaboxNidZeroPrefixes(t *testing.T) {
	le := binary.LittleEndian
	img := make([]byte, 3<<12)
	// The metabox inode has nid 0 in block 1, with 4096 bytes of data at
	// block 2. A regular inode with nid 1 follows it.
	le.PutUint16(img[4096+4:], modeRegular|0o644)
	le.PutUint32(img[4096+8:], 4096)
	le.PutUint32(img[4096+16:], 2)
	// The metabox inode holds the prefix: user. and an infix. Another
	// prefix at the image's start would be read if the prefixes were
	// wrongly taken as plain.
	le.PutUint16(img[2<<12:], 5)
	img[2<<12+2] = 1
	copy(img[2<<12+3:], "box.")
	le.PutUint16(img, 5)
	img[2] = 6
	copy(img[3:], "bad.")
	// The regular inode has one xattr with the long prefix, after the
	// 12-byte xattr header.
	in := img[4096+32:]
	le.PutUint16(in[2:], 3)
	le.PutUint16(in[4:], modeRegular|0o644)
	x := in[32+12:]
	x[0], x[1] = 1, 0x80
	le.PutUint16(x[2:], 1)
	x[4], x[5] = 'a', 'v'
	f := &FS{r: bytes.NewReader(img), blkBits: 12, incompat: featureIncompatMetabox, metaBlkAddr: 1, prefixCount: 1}
	f.metabox = sharedData{fsys: f, what: "metabox inode", zeroNid: true}
	f.packed = sharedData{fsys: f, what: "packed inode"}
	vi, err := f.inode(1)
	if err != nil {
		t.Fatal(err)
	}
	if attrs, err := vi.xattrs(); err != nil || len(attrs) != 1 || attrs["user.box.a"] != "v" {
		t.Errorf("xattrs %q, %v, want user.box.a", attrs, err)
	}
}

func TestConcurrentReadAt(t *testing.T) {
	img, _ := mkfs(t, testTree(), false, "-zlz4")
	fsys := openImage(t, img)
	want, err := fsys.ReadFile("text")
	if err != nil {
		t.Fatal(err)
	}
	f, err := fsys.Open("text")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ra := f.(io.ReaderAt)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			buf := make([]byte, 3000)
			for i := range 100 {
				off := (i*7919 + g*104729) % (len(want) - len(buf))
				if n, err := ra.ReadAt(buf, int64(off)); n != len(buf) || err != nil || !bytes.Equal(buf, want[off:off+len(buf)]) {
					t.Errorf("ReadAt at %d read %d bytes, %v, not the data", off, n, err)
					return
				}
			}
		})
	}
	wg.Wait()

	// Close the file during reads.
	closing, err := fsys.Open("text")
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		wg.Go(func() {
			buf := make([]byte, 3000)
			for range 20 {
				if _, err := closing.(io.ReaderAt).ReadAt(buf, 0); err != nil && !errors.Is(err, errClosed) {
					t.Errorf("ReadAt with Close: %v", err)
					return
				}
			}
		})
	}
	if err := closing.Close(); err != nil {
		t.Error(err)
	}
	wg.Wait()
}

func TestSeekWhence(t *testing.T) {
	img, _ := mkfs(t, testTree(), false)
	f, err := openImage(t, img).Open("text")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	s := f.(io.Seeker)
	if _, err := s.Seek(5, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Seek(11, 99); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("Seek of whence 99: %d, %v, want %v", n, err, fs.ErrInvalid)
	}
	if n, err := s.Seek(0, io.SeekCurrent); n != 5 || err != nil {
		t.Errorf("position after the invalid Seek: %d, %v, want 5", n, err)
	}
}

// eofReader reads b and returns io.EOF with any read that reaches its
// end, full or not, as io.ReaderAt allows.
type eofReader struct{ b []byte }

func (r eofReader) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(r.b)) {
		return 0, io.EOF
	}
	n := copy(p, r.b[off:])
	if off+int64(n) == int64(len(r.b)) {
		return n, io.EOF
	}
	return n, nil
}

// errReader reads b and fails with err past n bytes. If full is set, it
// instead returns the whole read along with err.
type errReader struct {
	b    []byte
	n    int64
	err  error
	full bool
}

func (r errReader) ReadAt(p []byte, off int64) (int, error) {
	if r.full {
		if off >= int64(len(r.b)) {
			return 0, io.EOF
		}
		n := copy(p, r.b[off:])
		if off+int64(len(p)) > r.n {
			return n, r.err
		}
		return n, nil
	}
	end := min(off+int64(len(p)), r.n, int64(len(r.b)))
	if off >= end {
		return 0, r.err
	}
	n := copy(p, r.b[off:end])
	if n < len(p) {
		return n, r.err
	}
	return n, nil
}

func TestReaderAtErrors(t *testing.T) {
	// An image of one block, so the checksum read goes to its end.
	img, _ := mkfs(t, nil, true)
	b, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	fsys, err := Open(eofReader{b})
	if err != nil {
		t.Fatalf("Open of a reader of io.EOF at the end: %v", err)
	}
	if len(b) != 1<<fsys.blkBits || fsys.compat&featureCompatSuperChecksum == 0 {
		t.Fatalf("image of %d bytes, compat 0x%x, not of a checksummed block", len(b), fsys.compat)
	}

	errRead := errors.New("read failed")
	for _, n := range []int64{superOffset + 64, superOffset + superBaseSize + 4, 2048} {
		for _, full := range []bool{false, true} {
			if _, err := Open(errReader{b, n, errRead, full}); !errors.Is(err, errRead) {
				t.Errorf("Open of a read failing past %d, full %v: %v, want %v", n, full, err, errRead)
			}
		}
	}
}
