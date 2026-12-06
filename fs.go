// SPDX-FileCopyrightText: The go-erofs Authors
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: Apache-2.0

// Changed from the EROFS project's go-erofs.

package erofs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// Stat describes an inode. It is what Sys returns for an entry's
// fs.FileInfo.
type Stat struct {
	// Mode is the inode's mode as an fs.FileMode, including its type.
	Mode fs.FileMode
	// UnixMode is the mode as recorded in the image, with Linux's bits.
	UnixMode uint16
	Size     int64
	// InodeLayout is how the data is stored: 0 and 2 mean uncompressed, 1
	// and 3 compressed, and 4 in chunks.
	InodeLayout uint8
	// Rdev is the device number of a device, encoded as Linux's dev_t.
	Rdev uint64
	// Ino is the inode's nid, which hard links share.
	Ino      uint64
	UID, GID uint32
	Mtime    int64
	MtimeNs  uint32
	Nlink    uint32
	// Xattrs maps extended attribute names to values. It is nil if there
	// are none.
	Xattrs map[string]string
}

// maxSymlinks is how many symlinks a path may go through, 40 as in
// Linux.
const maxSymlinks = 40

// maxSymlinkSize is the longest symlink target that is read, PATH_MAX as
// in Linux.
const maxSymlinkSize = 4096

// root returns the root directory's inode.
func (f *FS) root() (*inode, error) {
	return f.inode(f.rootNid)
}

// resolve returns the inode at name, which must be a valid fs.FS path,
// and its base name. It follows symlinks along the way, and a final one
// too if follow is set. An absolute symlink target is relative to the
// image's root.
func (f *FS) resolve(op, name string, follow bool) (*inode, string, error) {
	if !fs.ValidPath(name) {
		return nil, "", &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	fail := func(err error) (*inode, string, error) {
		return nil, "", &fs.PathError{Op: op, Path: name, Err: err}
	}
	vi, err := f.root()
	if err != nil {
		return fail(err)
	}
	if name == "." {
		return vi, ".", nil
	}
	// rest holds the remaining components, and dir is the path of vi.
	rest := strings.Split(name, "/")
	var dir []string
	links := 0
	for len(rest) > 0 {
		part := rest[0]
		rest = rest[1:]
		if vi.mode&modeTypeMask != modeDir {
			return fail(ErrNotDirectory)
		}
		switch part {
		case ".", "":
			continue
		case "..":
			if len(dir) > 0 {
				dir = dir[:len(dir)-1]
			}
			if vi, err = f.walk(dir); err != nil {
				return fail(err)
			}
			continue
		}
		e, err := lookup(vi, part)
		if err != nil {
			return fail(err)
		}
		next, err := f.inode(e.nid)
		if err != nil {
			return fail(err)
		}
		if next.mode&modeTypeMask == modeSymlink && (follow || len(rest) > 0) {
			links++
			if links > maxSymlinks {
				return fail(ErrLoop)
			}
			target, err := readLink(next)
			if err != nil {
				return fail(err)
			}
			if target == "" {
				return fail(fs.ErrNotExist)
			}
			if path.IsAbs(target) {
				dir = nil
				if vi, err = f.root(); err != nil {
					return fail(err)
				}
			}
			rest = append(strings.Split(target, "/"), rest...)
			continue
		}
		vi = next
		dir = append(dir, part)
	}
	base := path.Base(name)
	return vi, base, nil
}

// walk returns the directory at path dir, whose components resolve has
// already found to be directories.
func (f *FS) walk(dir []string) (*inode, error) {
	vi, err := f.root()
	for _, part := range dir {
		if err != nil {
			return nil, err
		}
		var e dirent
		if e, err = lookup(vi, part); err != nil {
			return nil, err
		}
		vi, err = f.inode(e.nid)
	}
	return vi, err
}

// readLink returns the target of a symlink.
func readLink(vi *inode) (string, error) {
	if err := vi.checkSymlinkSize(); err != nil {
		return "", err
	}
	b := make([]byte, vi.size)
	if _, err := (&dataReader{vi: vi}).ReadAt(b, 0); err != nil && err != io.EOF {
		return "", err
	}
	return string(b), nil
}

func (vi *inode) checkSymlinkSize() error {
	if vi.mode&modeTypeMask == modeSymlink && vi.size > maxSymlinkSize {
		return errCorrupt("symlink target of %d bytes", vi.size)
	}
	return nil
}

// Open opens the file at name, following symlinks. A directory's fs.File
// is also an fs.ReadDirFile, and any other file's is also an io.ReaderAt
// and an io.Seeker.
func (f *FS) Open(name string) (fs.File, error) {
	vi, base, err := f.resolve("open", name, true)
	if err != nil {
		return nil, err
	}
	return newFile(vi, base), nil
}

// Stat returns the fs.FileInfo of the file at name, following symlinks.
func (f *FS) Stat(name string) (fs.FileInfo, error) {
	vi, base, err := f.resolve("stat", name, true)
	if err != nil {
		return nil, err
	}
	return stat(vi, base, "stat", name)
}

// Lstat returns the fs.FileInfo of the file at name without following a
// symlink there.
func (f *FS) Lstat(name string) (fs.FileInfo, error) {
	vi, base, err := f.resolve("lstat", name, false)
	if err != nil {
		return nil, err
	}
	return stat(vi, base, "lstat", name)
}

// ReadLink returns the target of the symlink at name.
func (f *FS) ReadLink(name string) (string, error) {
	vi, _, err := f.resolve("readlink", name, false)
	if err != nil {
		return "", err
	}
	if vi.mode&modeTypeMask != modeSymlink {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	target, err := readLink(vi)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: err}
	}
	return target, nil
}

// ReadDir returns the entries of the directory at name, sorted by name.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	vi, _, err := f.resolve("readdir", name, true)
	if err != nil {
		return nil, err
	}
	if vi.mode&modeTypeMask != modeDir {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: ErrNotDirectory}
	}
	ents, err := dirEntries(vi)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	n, err := resolveTypes(ents)
	if err != nil {
		return ents[:n], &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	return ents, nil
}

// ReadFile returns the contents of the file at name.
func (f *FS) ReadFile(name string) ([]byte, error) {
	vi, _, err := f.resolve("read", name, true)
	if err != nil {
		return nil, err
	}
	if vi.mode&modeTypeMask == modeDir {
		return nil, &fs.PathError{Op: "read", Path: name, Err: ErrIsDirectory}
	}
	// Read the way io.ReadAll does instead of allocating the size up
	// front, since a corrupt image's data may be shorter than its size.
	b, err := io.ReadAll(io.NewSectionReader(&dataReader{vi: vi}, 0, int64(vi.size)))
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: name, Err: err}
	}
	return b, nil
}

// dirEntries returns the entries of a directory, sorted by name. Entries
// of an unknown type still need resolveTypes before they are returned.
func dirEntries(vi *inode) ([]fs.DirEntry, error) {
	ents, err := readDir(vi)
	if err != nil {
		return nil, err
	}
	out := make([]fs.DirEntry, len(ents))
	for i, e := range ents {
		out[i] = &DirEntry{fsys: vi.fsys, e: e}
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// resolveTypes gets the type of each entry of an unknown type from its
// inode. Linux reports such an entry as DT_UNKNOWN, and os.ReadDir then
// gets its type with lstat. That way IsDir is true for a directory.
//
// If an inode can't be read, resolveTypes stops there and returns the
// number of entries before it, which are ready to be returned, with the
// error.
func resolveTypes(ents []fs.DirEntry) (int, error) {
	for i, d := range ents {
		d := d.(*DirEntry)
		if d.e.ftype != 0 && d.e.ftype <= ftSymlink {
			continue
		}
		vi, err := d.fsys.inode(d.e.nid)
		if err != nil {
			return i, fmt.Errorf("entry %q: %w", d.e.name, err)
		}
		d.e.ftype = modeFtype(vi.mode)
	}
	return len(ents), nil
}

// stat returns the fs.FileInfo of vi, named base, including its xattrs.
func stat(vi *inode, base, op, name string) (fs.FileInfo, error) {
	info, err := newFileInfo(vi, base)
	if err != nil {
		return nil, &fs.PathError{Op: op, Path: name, Err: err}
	}
	return info, nil
}

// fileInfo is the fs.FileInfo of an inode.
type fileInfo struct {
	name string
	st   *Stat
}

func newFileInfo(vi *inode, name string) (*fileInfo, error) {
	attrs, err := vi.xattrs()
	if err != nil {
		return nil, err
	}
	return &fileInfo{name: name, st: &Stat{
		Mode:        goMode(vi.mode),
		UnixMode:    vi.mode,
		Size:        int64(vi.size),
		InodeLayout: vi.layout,
		Rdev:        uint64(vi.rdev),
		Ino:         vi.nid,
		UID:         vi.uid,
		GID:         vi.gid,
		Mtime:       vi.mtime,
		MtimeNs:     vi.mtimeNsec,
		Nlink:       vi.nlink,
		Xattrs:      attrs,
	}}, nil
}

func (fi *fileInfo) Name() string       { return fi.name }
func (fi *fileInfo) Size() int64        { return fi.st.Size }
func (fi *fileInfo) Mode() fs.FileMode  { return fi.st.Mode }
func (fi *fileInfo) IsDir() bool        { return fi.st.Mode.IsDir() }
func (fi *fileInfo) Sys() any           { return fi.st }
func (fi *fileInfo) ModTime() time.Time { return time.Unix(fi.st.Mtime, int64(fi.st.MtimeNs)) }

// goMode converts a mode with Linux's bits to an fs.FileMode.
func goMode(mode uint16) fs.FileMode {
	m := fs.FileMode(mode & 0o777)
	switch mode & modeTypeMask {
	case modeDir:
		m |= fs.ModeDir
	case modeChar:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case modeBlock:
		m |= fs.ModeDevice
	case modeFIFO:
		m |= fs.ModeNamedPipe
	case modeSocket:
		m |= fs.ModeSocket
	case modeSymlink:
		m |= fs.ModeSymlink
	}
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

// DirEntry is an entry returned by ReadDir. Its name is kept as stored in
// the image, including names that aren't valid UTF-8.
type DirEntry struct {
	fsys *FS
	e    dirent
}

func (d *DirEntry) Name() string      { return d.e.name }
func (d *DirEntry) IsDir() bool       { return d.e.ftype == ftDirectory }
func (d *DirEntry) Type() fs.FileMode { return fileMode(d.e.ftype) }

func (d *DirEntry) Info() (fs.FileInfo, error) {
	vi, err := d.fsys.inode(d.e.nid)
	if err != nil {
		return nil, err
	}
	return newFileInfo(vi, d.e.name)
}

// Open opens the entry directly, even if its name is not a valid fs.FS
// path. Reading a symlink opened this way returns its target.
func (d *DirEntry) Open() (fs.File, error) {
	vi, err := d.fsys.inode(d.e.nid)
	if err == nil {
		err = vi.checkSymlinkSize()
	}
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: d.Name(), Err: err}
	}
	return newFile(vi, d.Name()), nil
}

func (d *DirEntry) String() string { return fs.FormatDirEntry(d) }

// file is an open file or directory.
type file struct {
	vi   *inode
	name string
	// mu protects the reader's compression state and serializes ReadAt with
	// Close.
	mu  sync.Mutex
	r   dataReader
	off int64
	// ents holds a directory's entries not yet returned by ReadDir, once
	// they have been read.
	ents []fs.DirEntry
	read bool
}

func newFile(vi *inode, name string) *file {
	return &file{vi: vi, name: name, r: dataReader{vi: vi}}
}

// errClosed is returned when a file is used after it has been closed.
var errClosed = errors.New("file already closed")

func (f *file) Stat() (fs.FileInfo, error) {
	if f.vi == nil {
		return nil, errClosed
	}
	return newFileInfo(f.vi, f.name)
}

func (f *file) Read(p []byte) (int, error) {
	n, err := f.ReadAt(p, f.off)
	f.off += int64(n)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// ReadAt reads the file's data at off.
func (f *file) ReadAt(p []byte, off int64) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.vi == nil:
		return 0, errClosed
	case f.vi.mode&modeTypeMask == modeDir:
		return 0, &fs.PathError{Op: "read", Path: f.name, Err: ErrIsDirectory}
	}
	return f.r.ReadAt(p, off)
}

// Seek sets where Read reads next.
func (f *file) Seek(offset int64, whence int) (int64, error) {
	if f.vi == nil {
		return 0, errClosed
	}
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += f.off
	case io.SeekEnd:
		offset += int64(f.vi.size)
	default:
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	if offset < 0 {
		return 0, &fs.PathError{Op: "seek", Path: f.name, Err: fs.ErrInvalid}
	}
	f.off = offset
	return offset, nil
}

// ReadDir returns the next n entries of a directory, sorted by name, as
// fs.ReadDirFile specifies. If the inode of an entry of an unknown type
// can't be read, it returns the entries before that one with the error, and
// the next call starts again at that entry.
func (f *file) ReadDir(n int) ([]fs.DirEntry, error) {
	if f.vi == nil {
		return nil, errClosed
	}
	if f.vi.mode&modeTypeMask != modeDir {
		return nil, &fs.PathError{Op: "readdir", Path: f.name, Err: ErrNotDirectory}
	}
	if !f.read {
		ents, err := dirEntries(f.vi)
		if err != nil {
			return nil, &fs.PathError{Op: "readdir", Path: f.name, Err: err}
		}
		f.ents, f.read = ents, true
	}
	if n > 0 && len(f.ents) == 0 {
		return nil, io.EOF
	}
	if n <= 0 || n > len(f.ents) {
		n = len(f.ents)
	}
	n, err := resolveTypes(f.ents[:n])
	ents := f.ents[:n:n]
	f.ents = f.ents[n:]
	if len(f.ents) == 0 {
		// Don't keep the entries alive once they have all been returned.
		f.ents = nil
	}
	if err != nil {
		return ents, &fs.PathError{Op: "readdir", Path: f.name, Err: err}
	}
	return ents, nil
}

func (f *file) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.vi == nil {
		return errClosed
	}
	f.vi = nil
	return nil
}

var (
	_ fs.StatFS     = (*FS)(nil)
	_ fs.ReadDirFS  = (*FS)(nil)
	_ fs.ReadFileFS = (*FS)(nil)
	_ fs.ReadLinkFS = (*FS)(nil)
	_ io.ReaderAt   = (*file)(nil)
	_ io.Seeker     = (*file)(nil)
)
