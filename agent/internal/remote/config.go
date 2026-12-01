// Package remote carries out the few things that change this machine or reach through it: restarting a service,
// rebooting, running a command from a fixed list, a terminal, and a tunnel to a device.
//
// The server is not trusted with any of it. What may be done is listed in the agent's own config. Every single use is
// approved by somebody whose key or secret is in that config too, and checked here: the server passes approvals and
// encrypted bytes along, and can neither make nor change nor repeat one.
package remote

import (
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

const (
	maxApprovers = 8
	maxListed    = 30
	secretBytes  = 20
)

// Config is the "remote" block of the agent's config. Nothing is possible without it.
type Config struct {
	// Approvers may approve things. Without one nothing is possible.
	Approvers []Approver `json:"approvers"`
	// Services may be restarted.
	Services []string `json:"services,omitempty"`
	// Reboot allows rebooting this machine.
	Reboot bool `json:"reboot,omitempty"`
	// Commands may be run, exactly as they are written here: no shell, and nothing can be added to them.
	Commands map[string][]string `json:"commands,omitempty"`
	// Terminal allows a terminal as this user.
	Terminal *Terminal `json:"terminal,omitempty"`
	// Tunnels (address:port) may be reached through this machine.
	Tunnels []string `json:"tunnels,omitempty"`
}

type Terminal struct {
	User string `json:"user"`
}

// Approver is a phone, which shares a secret with this agent and approves actions, or a computer, which has a key of
// its own and opens terminals and tunnels.
type Approver struct {
	Name   string `json:"name"`
	Secret string `json:"secret,omitempty"`
	Key    string `json:"key,omitempty"`
}

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	serviceRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,99}$`)
	userRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)
	b32       = base32.StdEncoding.WithPadding(base32.NoPadding)
)

// decodeSecret accepts a secret the way people copy it: in groups, in any case.
func decodeSecret(s string) ([]byte, error) {
	b, err := b32.DecodeString(strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s)))
	if err != nil || len(b) != secretBytes {
		return nil, errors.New("is not a secret made by this program")
	}
	return b, nil
}

func decodeKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("is not a key made by this program")
	}
	return b, nil
}

func (c Config) Validate(allow netscan.Allow) error {
	if len(c.Approvers) == 0 {
		return errors.New("remote: list at least one approver")
	}
	if len(c.Approvers) > maxApprovers {
		return fmt.Errorf("remote: at most %d approvers", maxApprovers)
	}
	seen, used := map[string]bool{}, map[string]bool{}
	for _, a := range c.Approvers {
		if !nameRe.MatchString(a.Name) {
			return fmt.Errorf("remote: %q is not a name for an approver (a-z, 0-9 and -)", a.Name)
		}
		if seen[a.Name] {
			return fmt.Errorf("remote: approver %s is listed twice", a.Name)
		}
		seen[a.Name] = true
		var id string
		switch {
		case (a.Secret == "") == (a.Key == ""):
			return fmt.Errorf("remote: approver %s needs either a secret or a key", a.Name)
		case a.Secret != "":
			b, err := decodeSecret(a.Secret)
			if err != nil {
				return fmt.Errorf("remote: the secret of %s %w", a.Name, err)
			}
			id = string(b)
		default:
			b, err := decodeKey(a.Key)
			if err != nil {
				return fmt.Errorf("remote: the key of %s %w", a.Name, err)
			}
			id = string(b)
		}
		if used[id] {
			return fmt.Errorf("remote: approver %s has the secret or key of another one", a.Name)
		}
		used[id] = true
	}
	if len(c.Services) > maxListed || len(c.Commands) > maxListed || len(c.Tunnels) > maxListed {
		return fmt.Errorf("remote: at most %d services, commands and tunnels each", maxListed)
	}
	for _, s := range c.Services {
		if !serviceRe.MatchString(s) {
			return fmt.Errorf("remote: %q is not the name of a service", s)
		}
	}
	for n, argv := range c.Commands {
		if !nameRe.MatchString(n) {
			return fmt.Errorf("remote: %q is not a name for a command (a-z, 0-9 and -)", n)
		}
		if len(argv) == 0 || !filepath.IsAbs(argv[0]) {
			return fmt.Errorf("remote: command %s starts with the full path of a program", n)
		}
		for _, a := range argv {
			if strings.ContainsRune(a, 0) {
				return fmt.Errorf("remote: command %s contains a zero byte", n)
			}
		}
	}
	if c.Terminal != nil && !userRe.MatchString(c.Terminal.User) {
		return errors.New("remote: say which user the terminal is for")
	}
	for _, t := range c.Tunnels {
		if _, err := tunnel(t, allow); err != nil {
			return err
		}
	}
	return nil
}

// tunnel accepts one port of a device in the agent's networks, or of this machine itself. Addresses only: a name could
// come to mean another device.
func tunnel(s string, allow netscan.Allow) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("remote: tunnel %q is not an address with a port, like 192.168.1.1:443", s)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return netip.AddrPort{}, fmt.Errorf("remote: tunnel %q has no valid port", s)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("remote: tunnel %q names no address", s)
	}
	if ip != netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
		if ip, err = allow.Address(host); err != nil {
			return netip.AddrPort{}, fmt.Errorf("remote: tunnel: %w", err)
		}
	}
	return netip.AddrPortFrom(ip, uint16(n)), nil
}

// HasSecrets says whether the config must be kept from other users of this machine.
func (c Config) HasSecrets() bool {
	for _, a := range c.Approvers {
		if a.Secret != "" {
			return true
		}
	}
	return false
}
