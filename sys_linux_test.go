// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package erofs

import "syscall"

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o600) }

func setxattr(path, name string, value []byte) error {
	return syscall.Setxattr(path, name, value, 0)
}
