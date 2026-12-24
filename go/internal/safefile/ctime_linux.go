//go:build linux

package safefile

import (
	"os"
	"syscall"
)

// ctimeOf reports the inode change time, which no
// utimens call can restore.
func ctimeOf(info os.FileInfo) (syscall.Timespec, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return syscall.Timespec{}, false
	}
	return st.Ctim, true
}
