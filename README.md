<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# go-erofs

`pxy.se/go/erofs` is a Go library for reading EROFS images, compressed or
not, through Go's `io/fs` interfaces. It is based on the reader from the
EROFS project's [go-erofs](https://github.com/erofs/go-erofs), called
upstream here. It leaves out upstream's writer, and adds decompression and
the newer format features that upstream can't read.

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
- Compressed files are decompressed the way Linux decompresses them. The
  supported algorithms are lz4, lzma (MicroLZMA), deflate and zstd, with
  compact and full indexes, big pclusters, tail packing, fragments,
  deduplicated and interlaced pclusters, and the extent records of 48-bit
  images.
- Uncompressed files may use a flat layout, inline tails, or chunks. Chunks
  can be stored on extra devices or embedded in a flattened image.
- Images with newer features can be read too, such as 48-bit block
  addresses, the metabox inode for compressed metadata, compact inodes with
  their own mtimes, long xattr name prefixes and omitted `.` entries.
- A symlink's absolute target is resolved from the root of the image.
- `ReadDir` preserves filenames as stored in the image. To open a name
  that contains invalid UTF-8, use `Open` on the `*erofs.DirEntry` returned
  by `ReadDir`. A symlink opened this way can be read to get its target.

Like Linux, `Open` checks the superblock checksum and refuses images with
incompatible features it doesn't know. Extended attributes whose prefix
isn't known are left out, as Linux leaves them out.

## Differences from upstream

The package keeps upstream's `Open`, `WithExtraDevices` and `Stat`, with
these changes:

- There is no writer.
- `Open` returns an `*FS`, which is an `fs.FS`.
- `Stat.Mtime` is signed, so that it can hold an mtime before 1970, and
  `Stat.Rdev` is a Linux `dev_t`. `Stat.UnixMode` is the mode as recorded in
  the image.
- `Open` can read an image with extra devices from a single reader. When
  no extra device readers are supplied, it treats the image as flattened and
  reads each device at its nonzero unified block address. Any bytes in the
  declared device range are read as device data, including padding. Reading
  an unmapped device or reaching the end of the image reader before a mapped
  read completes returns `ErrNoDevice`. A read outside the declared device
  range returns `ErrInvalid`.
- Paths are those that `fs.ValidPath` accepts, without a leading `/`.

## Restricted processes

The library doesn't open any files itself. A restricted process can open
the image and its extra devices before applying its restrictions, and pass
them in as `io.ReaderAt`s.

## Testing

```
make test
make vet
EROFS_REQUIRE_TOOLS=1 make test
EROFS_MKFS=/path/to/mkfs.erofs make test
make fuzz                    # each target for FUZZTIME, default 10s
```

The tests build images with `mkfs.erofs`, from a tar archive and from a
directory, in each layout and compression it can make, and check every
entry's metadata and data. They are skipped if `mkfs.erofs` is missing,
unless `EROFS_REQUIRE_TOOLS=1` is set, as it is in CI. `EROFS_MKFS` selects
a different `mkfs.erofs`. Images that need features newer than its version
are skipped. For those, CI builds erofs-utils 1.9.4 with upstream's later
fix for a crash on `--compress-hints` lines that name an algorithm. Images
built with such hints are skipped if `mkfs.erofs` crashes on them, as
versions 1.9 to 1.9.4 do.

## License

The files that come from upstream, with changes, are under the Apache
License 2.0, like upstream (see [LICENSE-APACHE](LICENSE-APACHE)). The rest
is under the MIT license (see [LICENSE](LICENSE)). That includes the mapping
and decompression of compressed files, ported from erofs-utils's `lib/`,
which is `GPL-2.0+ OR MIT`. Each file's SPDX header says which license
applies.

## Conventions

Return errors for expected failures. A panic means there is a bug.
