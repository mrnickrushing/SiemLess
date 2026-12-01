//go:build !windows

package remote

import "syscall"

var hungUp = []error{syscall.ECONNRESET, syscall.EPIPE}
