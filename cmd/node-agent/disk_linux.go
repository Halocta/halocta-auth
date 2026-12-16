//go:build linux

package main

import "syscall"

// diskUsed is how full the filesystem holding path is, in percent; -1
// when that cannot be read.
func diskUsed(path string) int {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return -1
	}
	total := st.Blocks * uint64(st.Bsize)
	if total == 0 {
		return -1
	}
	free := st.Bavail * uint64(st.Bsize)
	return int((total - free) * 100 / total)
}
