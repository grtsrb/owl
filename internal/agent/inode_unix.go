//go:build unix

package agent

import (
	"io/fs"
	"syscall"
)

// inode returns the file's inode number (nil where unavailable).
func inode(fi fs.FileInfo) any {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return nil
}
