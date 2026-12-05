// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd

package erofs

import "errors"

// These systems have neither syscall.Mkfifo nor syscall.Setxattr, so
// writeDir leaves out FIFOs and xattrs.

func mkfifo(string) error { return errors.ErrUnsupported }

func setxattr(string, string, []byte) error { return errors.ErrUnsupported }
