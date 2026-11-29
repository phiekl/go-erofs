<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# go-erofs

`pxy.se/go/erofs` is a Go library for reading EROFS images, compressed or
not, through Go's `io/fs` interfaces. It is based on the reader of the EROFS
project's [go-erofs](https://github.com/erofs/go-erofs), here called upstream,
without its writer, and adds the decompression and newer format features
upstream doesn't read.

## Example

List the files of an image with their sizes and owners.

```go
import (
	"fmt"
	"io/fs"
	"os"

	"pxy.se/go/erofs"
)

func listFiles(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	image, err := erofs.Open(f)
	if err != nil {
		return err
	}
	walk := func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		st := info.Sys().(*erofs.Stat)
		fmt.Printf("%v %d:%d %9d %s\n",
			info.Mode(), st.UID, st.GID, info.Size(), name)
		return nil
	}
	return fs.WalkDir(image, ".", walk)
}
```

## What it reads

- `Open` reads the superblock and returns an `FS`, which implements
  `fs.FS`, `fs.StatFS`, `fs.ReadDirFS`, `fs.ReadFileFS` and `fs.ReadLinkFS`.
  A file it opens is also an `io.ReaderAt` and an `io.Seeker`.
- The `fs.FileInfo` of an entry gives its inode as a `*Stat`, with its
  owner, mtime in nanoseconds, link count, device number and extended
  attributes. Hard links share the inode number `Stat.Ino`.
- Compressed files are decompressed as Linux decompresses them, of lz4,
  lzma (MicroLZMA), deflate and zstd, with compact and full indexes, big
  pclusters, tail packing, fragments, deduplicated and interlaced pclusters,
  and the extent records of 48-bit images.
- Uncompressed files may be flat, with inline tails, or in chunks, which
  can be on extra devices given with `WithExtraDevices`.
- Images of the newer features are read too, as 48-bit block addresses,
  the metabox inode of compressed metadata, compact inodes with their own
  mtimes, long xattr name prefixes and omitted `.` entries.
- A symlink's absolute target leads from the root of the image.
- `ReadDir` preserves filenames as stored in the image. To open a name
  that contains invalid UTF-8, use `Open` on the `*erofs.DirEntry` returned
  by `ReadDir`. A symlink opened this way can be read to get its target.

Like Linux, `Open` checks the superblock checksum and refuses images of
incompatible features it doesn't know. Extended attributes of no known
prefix are left out, as Linux leaves them out.

## Differences from upstream

The package keeps the `Open`, `WithExtraDevices` and `Stat` of upstream, with
these changes.

- There is no writer.
- `Open` returns an `*FS`, which is an `fs.FS`.
- `Stat.Mtime` is signed, as an mtime before 1970 is, and `Stat.Rdev` is
  a Linux `dev_t`. `Stat.UnixMode` is the mode as the image records it.
- An image with extra devices opens without them, and reading data on one
  fails with `ErrNoDevice`.
- Paths are those `fs.ValidPath` accepts, without a leading `/`.

## Restricted processes

The library opens no files. A restricted process can open the image and its
extra devices before applying its restrictions and pass them as
`io.ReaderAt`s.

## Testing

```
make test
make vet
EROFS_REQUIRE_TOOLS=1 make test
EROFS_MKFS=/path/to/mkfs.erofs make test
make fuzz                    # each target for FUZZTIME, default 10s
```

Tests build images with `mkfs.erofs` from a tar archive and from a
directory, in each layout and compression it can make, and check every
entry's metadata and data. They are skipped without `mkfs.erofs`, unless
`EROFS_REQUIRE_TOOLS=1` is set, as it is in CI. `EROFS_MKFS` names another
`mkfs.erofs`. The images of features newer than its version are skipped.
CI builds erofs-utils 1.9.4 for them, with upstream's later fix of a crash
on `--compress-hints` lines that name an algorithm. The images given such
hints are skipped with a `mkfs.erofs` that crashes on them, as 1.9 to 1.9.4
do.

## License

The files from upstream, changed, are under the Apache License 2.0, as
upstream is (see [LICENSE-APACHE](LICENSE-APACHE)). The rest is under the MIT
license (see [LICENSE](LICENSE)), including the mapping and decompression
of compressed files, ported from erofs-utils's `lib/`, which is
`GPL-2.0+ OR MIT`. Each file's SPDX header says which applies.

## Conventions

Return errors for expected failures. A panic means there is a bug.
