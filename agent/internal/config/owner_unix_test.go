//go:build unix

package config

import (
	"os"
	"syscall"
	"testing"
	"time"
)

type owned struct{ uid uint32 }

func (o owned) Sys() any         { return &syscall.Stat_t{Uid: o.uid} }
func (owned) Name() string       { return "" }
func (owned) Size() int64        { return 0 }
func (owned) Mode() os.FileMode  { return 0o600 }
func (owned) ModTime() time.Time { return time.Time{} }
func (owned) IsDir() bool        { return false }

func TestOnlyRootAndOurselvesMayOwnIt(t *testing.T) {
	me := uint32(os.Geteuid())
	if !ours(owned{0}) || !ours(owned{me}) || ours(owned{me + 1}) {
		t.Fatal()
	}
}
