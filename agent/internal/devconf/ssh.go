package devconf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

const (
	maxConfig = 1 << 20 // as the device sends it
	maxSent   = 512 << 10
	timeLimit = 90 * time.Second
)

// Device is one whose configuration is backed up. It never leaves this host.
type Device struct {
	Address    string `json:"device"`
	Type       string `json:"type"`
	User       string `json:"user"`
	Key        string `json:"key"`         // file with a private key that has no passphrase
	KnownHosts string `json:"known_hosts"` // file with the device's own key
	Port       int    `json:"port,omitempty"`
	Legacy     bool   `json:"legacy,omitempty"` // accept algorithms that old devices need and OpenSSH no longer offers
}

var userName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,63}$`)

func (d Device) Validate(allow netscan.Allow) error {
	ip, err := allow.Address(d.Address)
	if err != nil {
		return fmt.Errorf("configs: %w", err)
	}
	if _, ok := kinds[d.Type]; !ok {
		return fmt.Errorf("configs: the type of %s is one of %s", ip, Kinds())
	}
	if !userName.MatchString(d.User) {
		return fmt.Errorf("configs: %s needs a user name", ip)
	}
	if !filepath.IsAbs(d.Key) || !filepath.IsAbs(d.KnownHosts) {
		return fmt.Errorf("configs: %s needs the full paths of key and known_hosts", ip)
	}
	if d.Port < 0 || d.Port > 65535 {
		return fmt.Errorf("configs: %s has a bad port", ip)
	}
	return nil
}

// arguments leaves ssh nothing to decide: no config files, no agent, no forwarding, no questions, no unknown host keys.
func arguments(d Device, ip netip.Addr) []string {
	port := d.Port
	if port == 0 {
		port = 22
	}
	quote := func(p string) string { return `"` + p + `"` } // ssh splits the list of files at spaces
	opts := []string{"BatchMode=yes", "StrictHostKeyChecking=yes", "UserKnownHostsFile=" + quote(d.KnownHosts), "GlobalKnownHostsFile=none",
		"UpdateHostKeys=no", "CheckHostIP=no", "VerifyHostKeyDNS=no", "IdentitiesOnly=yes", "IdentityAgent=none", "PreferredAuthentications=publickey",
		"PubkeyAuthentication=yes", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "GSSAPIAuthentication=no",
		"ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "PermitLocalCommand=no", "ProxyCommand=none", "ControlMaster=no",
		"ControlPath=none", "EscapeChar=none", "RequestTTY=no", "ConnectTimeout=15", "ConnectionAttempts=1", "ServerAliveInterval=15",
		"LogLevel=ERROR", "NumberOfPasswordPrompts=0"}
	if d.Legacy {
		opts = append(opts, "HostKeyAlgorithms=+ssh-rsa", "PubkeyAcceptedAlgorithms=+ssh-rsa", "Ciphers=+aes128-cbc,aes256-cbc",
			"KexAlgorithms=+diffie-hellman-group14-sha1")
	}
	args := []string{"-F", "none", "-T", "-4"}
	for _, o := range opts {
		args = append(args, "-o", o)
	}
	return append(args, "-i", d.Key, "-p", strconv.Itoa(port), "-l", d.User, "--", ip.String(), kinds[d.Type].command)
}

type limited struct {
	b     bytes.Buffer // not embedded: its ReadFrom would go around the limit
	limit int
	over  func()
}

func (l *limited) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > l.limit {
		l.over()
		return 0, errors.New("too long")
	}
	return l.b.Write(p)
}

// Fetch returns a device's configuration as it is, secrets included.
func Fetch(ctx context.Context, d Device, ip netip.Addr) (string, error) {
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		return "", errors.New("the OpenSSH client is not installed on the agent's host")
	}
	if _, err := os.Stat(d.Key); err != nil {
		return "", errors.New("the key file cannot be read")
	}
	if !privateFile(d.Key) {
		return "", errors.New("the key file is open to other users: run chmod 600 on it")
	}
	ctx, cancel := context.WithTimeout(ctx, timeLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, ssh, arguments(d, ip)...)
	for _, v := range os.Environ() {
		name, _, _ := strings.Cut(v, "=")
		if n := strings.ToUpper(name); !strings.HasPrefix(n, "SSH_") && !strings.HasPrefix(n, "SIEMLESS_") && n != "DISPLAY" {
			cmd.Env = append(cmd.Env, v)
		}
	}
	tooLong := false
	out := &limited{limit: maxConfig, over: func() { tooLong = true; cancel() }}
	said := &limited{limit: 16 << 10, over: func() {}}
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = out, said, 5*time.Second
	err = cmd.Run()
	switch {
	case tooLong:
		return "", errors.New("the configuration is larger than 1 MB")
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "", errors.New("the device took too long to answer")
	case ctx.Err() != nil:
		return "", ctx.Err()
	}
	if err != nil {
		if why := explain(said.b.String()); why != "" {
			return "", errors.New(why)
		}
		// Some devices end a good answer with a bad status, so what they said decides.
	}
	s := out.b.String()
	if strings.Contains(s, "--More--") || strings.Contains(s, "--- more ---") {
		return "", errors.New("the device stops after each page: switch paging off for this user")
	}
	if strings.Contains(s[:min(len(s), 400)], "% ") && whole(d.Type, s) != nil {
		return "", errors.New("the device does not let this user read its configuration")
	}
	return s, whole(d.Type, s)
}

// explain turns what ssh said into something that helps. Its own words may hold names and paths, so they stay here.
func explain(s string) string {
	s = strings.ToLower(s)
	for _, w := range [][2]string{
		{"remote host identification has changed", "the device's host key is not the one in known_hosts: it was replaced, or something else answers in its place"},
		{"host key verification failed", "the device's host key is not in known_hosts"},
		{"no such identity", "the key file cannot be read"},
		{"invalid format", "the key file cannot be read"},
		{"error in libcrypto", "the key file cannot be read"},
		{"no matching", "the device only offers old encryption: set legacy to true, or update it"},
		{"permission denied", "the device refuses this user or key"},
		{"too many authentication", "the device refuses this user or key"},
		{"connection refused", "the device does not answer on its SSH port"},
		{"timed out", "the device did not answer"},
		{"no route to host", "the device did not answer"},
		{"unreachable", "the device did not answer"},
		{"connection closed", "the device closed the connection"},
		{"connection reset", "the device closed the connection"},
	} {
		if strings.Contains(s, w[0]) {
			return w[1]
		}
	}
	return ""
}

func whole(name, s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("the device sent nothing")
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	for _, r := range kinds[name].complete {
		if !r.MatchString(s) {
			return errors.New("the answer is not a complete configuration of this type of device")
		}
	}
	return nil
}

func privateFile(path string) bool {
	if runtime.GOOS == "windows" {
		return true
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().Perm()&0o077 == 0
}
