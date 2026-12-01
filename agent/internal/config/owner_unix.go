//go:build unix

package config

import (
	"os"
	"syscall"
)

// ours reports whether a file belongs to root or to the user this runs as. Anybody else who owns it can change it.
func ours(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == 0 || int(st.Uid) == os.Geteuid())
}
