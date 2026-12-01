//go:build !linux

package remote

import (
	"errors"
	"os"
)

// HasTerminal says whether this system can open terminals.
const HasTerminal = false

type term struct {
	master *os.File
	exited chan struct{}
}

func openTerminal(string, uint16, uint16) (*term, error) {
	return nil, errors.New("terminals are available on Linux only")
}
func (t *term) resize(uint16, uint16) error { return nil }
func (t *term) close() int                  { return 0 }
