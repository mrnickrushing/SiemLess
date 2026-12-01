package remote

import "syscall"

var hungUp = []error{syscall.WSAECONNRESET, syscall.Errno(10053)} // and WSAECONNABORTED
