package devconf

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const keepVersions = 30

// Store keeps complete configurations in files that only this agent's user can read.
type Store struct {
	dir string
	key []byte
}

// Open creates the folder, and the key that marks are made with.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "mark.key")
	key, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		key = make([]byte, 32)
		if _, err = rand.Read(key); err == nil {
			err = write(path, key)
		}
	}
	if err != nil {
		return nil, err
	}
	if len(key) != 32 || !privateFile(path) {
		return nil, fmt.Errorf("%s is damaged or open to other users", path)
	}
	return &Store{dir, key}, nil
}

func write(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Clean is what may be sent: without secrets, and without lines that change by themselves.
func (s *Store) Clean(d Device, ip netip.Addr, raw string) (string, error) {
	r := redactor{key: s.key, salt: ip.String()}
	if kinds[d.Type].noMark {
		r.key = nil
	}
	out := r.Redact(d.Type, tidy(d.Type, raw))
	if len(out) > maxSent {
		return "", errors.New("the configuration is too large to compare")
	}
	return out, nil
}

// Keep stores a version if it differs from the latest one. The file is complete: it can be loaded into a device again.
// Where a change of password does not show (FortiOS), and for lines that are not compared, the latest file is replaced,
// so that it always is what the device has now.
func (s *Store) Keep(ip netip.Addr, raw, clean string, now time.Time) error {
	dir := filepath.Join(s.dir, ip.String())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(clean))
	tag := hex.EncodeToString(sum[:8])
	files, err := versions(dir)
	if err != nil {
		return err
	}
	if len(files) > 0 && strings.HasSuffix(files[len(files)-1], "-"+tag+".conf") {
		path := filepath.Join(dir, files[len(files)-1])
		if old, err := os.ReadFile(path); err == nil && string(old) == raw {
			return nil
		}
		return write(path, []byte(raw))
	}
	name := now.UTC().Format("20060102T150405.000Z") + "-" + tag + ".conf"
	if err := write(filepath.Join(dir, name), []byte(raw)); err != nil {
		return err
	}
	if files, err = versions(dir); err != nil {
		return err
	}
	for len(files) > keepVersions {
		if err := os.Remove(filepath.Join(dir, files[0])); err != nil {
			return err
		}
		files = files[1:]
	}
	return nil
}

func versions(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".conf") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// Backup fetches a device's configuration, keeps it here, and returns what may be sent.
func (s *Store) Backup(ctx context.Context, d Device, ip netip.Addr) (string, error) {
	raw, err := Fetch(ctx, d, ip)
	if err != nil {
		return "", err
	}
	clean, err := s.Clean(d, ip, raw)
	if err != nil {
		return "", err
	}
	if err := s.Keep(ip, raw, clean, time.Now()); err != nil {
		return "", errors.New("the backup could not be stored on the agent's host")
	}
	return clean, nil
}
