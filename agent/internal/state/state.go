// Package state persists what the agent must remember across restarts.
package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

type State struct {
	mu         sync.Mutex
	path       string
	EndpointID string            `json:"endpoint_id"`
	Token      string            `json:"token"`
	Offsets    map[string]int64  `json:"offsets"`
	FIM        map[string]string `json:"fim"`
	Isolated   bool              `json:"isolated"`
	// ServerIPs are the server addresses resolved when the host was isolated.
	// DNS is blocked while isolated, so the agent dials these directly.
	ServerIPs []string `json:"server_ips,omitempty"`
}

func Load(path string) (*State, error) {
	s := &State{path: path, Offsets: map[string]int64{}, FIM: map[string]string{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, err
	}
	if s.Offsets == nil {
		s.Offsets = map[string]int64{}
	}
	if s.FIM == nil {
		s.FIM = map[string]string{}
	}
	return s, nil
}

// Save writes atomically (temp file + rename) with mode 0600: it holds the agent's credential.
func (s *State) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *State) Lock()   { s.mu.Lock() }
func (s *State) Unlock() { s.mu.Unlock() }
