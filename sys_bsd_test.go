// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package erofs

import (
	"errors"
	"syscall"
)

// These systems have syscall.Mkfifo but not syscall.Setxattr, so writeDir
// leaves out xattrs.

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }

func setxattr(string, string, []byte) error { return errors.ErrUnsupported }
