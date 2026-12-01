//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/mrnickrushing/siemless/agent/internal/remote"
)

func stty(args ...string) (string, error) {
	c := exec.Command("stty", args...)
	c.Stdin = os.Stdin
	b, err := c.Output()
	return strings.TrimSpace(string(b)), err
}

func windowSize() (cols, rows uint16, err error) {
	s, err := stty("size")
	if err == nil {
		_, err = fmt.Sscan(s, &rows, &cols)
	}
	if err != nil {
		err = errors.New("run this in a terminal")
	}
	return cols, rows, err
}

func terminal(s *remote.Session) (int, error) {
	before, err := stty("-g")
	if err != nil {
		return 1, errors.New("run this in a terminal")
	}
	if _, err := stty("raw", "-echo"); err != nil {
		return 1, err
	}
	defer stty(before)
	size := make(chan os.Signal, 1)
	signal.Notify(size, syscall.SIGWINCH)
	defer signal.Stop(size)
	go func() {
		for range size {
			if c, r, err := windowSize(); err == nil {
				_ = s.Resize(c, r)
			}
		}
	}()
	code, err := s.Terminal(os.Stdin, os.Stdout)
	if err != nil {
		fmt.Fprint(os.Stderr, "\r\nThe session ended.\r\n")
		return 1, nil
	}
	return max(code, 0), nil
}
