//go:build !unix

package agent

import "io/fs"

func inode(fs.FileInfo) any { return nil }
