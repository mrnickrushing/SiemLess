//go:build !linux

package netscan

import (
	"errors"
	"net/netip"
)

// CanCheckRouter says whether networks can have a router here.
const CanCheckRouter = false

func changes(int) string { return "" }

func askRouter(site, netip.Addr) (string, error) { return "", errors.New("not on this system") }
