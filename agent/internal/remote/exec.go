package remote

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	execLimit = 5 * time.Minute
	maxOutput = 16000
)

// Steps are the programs an approved action runs. The arguments come from the config and from this program, never from
// the approval: that only chooses among them.
func (c Config) Steps(a Approval) ([][]string, error) {
	if err := c.allows(a); err != nil {
		return nil, err
	}
	switch a.Action {
	case Restart:
		return restartSteps(a.Target), nil
	case Reboot:
		return rebootSteps(), nil
	}
	return [][]string{c.Commands[a.Target]}, nil
}

// Do runs the steps one after another and stops at the first that fails.
func Do(ctx context.Context, steps [][]string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, execLimit)
	defer cancel()
	out := &tailBuffer{max: maxOutput}
	for _, argv := range steps {
		path, err := program(argv[0])
		if err != nil {
			return out.String(), err
		}
		cmd := exec.CommandContext(ctx, path, argv[1:]...)
		cmd.Stdout, cmd.Stderr = out, out
		cmd.Env = environment()
		cmd.Dir = filepath.Dir(path)
		ownGroup(cmd)
		cmd.WaitDelay = 5 * time.Second // a child that keeps the output open must not hold this up
		err = cmd.Run()
		if ctx.Err() != nil {
			return out.String(), errors.New("it took longer than 5 minutes and was stopped")
		}
		if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
			return out.String(), fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
	}
	return out.String(), nil
}

// program finds a program of the system in its own directories, whatever PATH the agent was started with.
func program(name string) (string, error) {
	if filepath.IsAbs(name) {
		return name, nil
	}
	for _, d := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		p := filepath.Join(d, name)
		if i, err := os.Stat(p); err == nil && i.Mode().IsRegular() && i.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not on this machine", name)
}

// tailBuffer keeps the end of what a program printed: that is where it says what went wrong.
type tailBuffer struct {
	max int
	b   []byte
	cut bool
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b, t.cut = append([]byte(nil), t.b[len(t.b)-t.max:]...), true
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	s := strings.ToValidUTF8(string(t.b), "?")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 32 || r >= 127 && r < 160 { // a terminal would take these for orders
			return -1
		}
		return r
	}, s)
	if t.cut {
		s = "(the beginning is cut off)\n" + s
	}
	return s
}
