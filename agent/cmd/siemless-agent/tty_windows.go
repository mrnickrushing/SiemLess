package main

import (
	"errors"

	"github.com/mrnickrushing/siemless/agent/internal/remote"
)

var errNoTTY = errors.New("open terminals from a Linux computer or a Mac. Tunnels work from Windows, too")

func windowSize() (cols, rows uint16, err error) { return 0, 0, errNoTTY }

func terminal(*remote.Session) (int, error) { return 1, errNoTTY }
