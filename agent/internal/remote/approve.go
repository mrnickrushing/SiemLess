package remote

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Actions that a phone's approval can be for. Terminals and tunnels are not among them: they need a connection that a
// computer's own key protects (see session.go).
const (
	Restart = "restart" // a service
	Reboot  = "reboot"
	Run     = "run" // a listed command
)

const (
	// Valid is how far an approval's time may be from this machine's clock.
	Valid = 5 * time.Minute
	// After this many wrong approvals in a row, nothing is accepted for a while.
	maxWrong = 5
	lockFor  = 15 * time.Minute
)

// Approval is what a phone approved, with the proof that it did. The server passes it on.
type Approval struct {
	Approver string
	Action   string
	Target   string
	At       int64 // milliseconds since 1970
	Proof    string
}

// message is what the proof is about. It names this agent, so an approval for one machine is nothing to another, and
// it starts with words that nothing else signs. No field can contain a line break (Check refuses those), so two
// different approvals never have the same message.
func (a Approval) message(endpoint string) []byte {
	return []byte(strings.Join([]string{"siemless-remote-v1", endpoint, a.Approver, a.Action, a.Target,
		strconv.FormatInt(a.At, 10)}, "\n"))
}

// Gate decides about approvals. It remembers the last one of each approver on disk, so none works twice.
type Gate struct {
	mu       sync.Mutex
	cfg      Config
	endpoint string
	path     string
	now      func() time.Time
	last     map[string]int64
	wrong    int
	locked   time.Time
}

// OpenGate reads what was accepted before. If that file is damaged it refuses to start: going on without it would
// let old approvals work again.
func OpenGate(cfg Config, endpoint, path string) (*Gate, error) {
	if endpoint == "" {
		return nil, errors.New("remote: this agent is not enrolled")
	}
	g := &Gate{cfg: cfg, endpoint: endpoint, path: path, now: time.Now, last: map[string]int64{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return g, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &g.last); err != nil || g.last == nil {
		return nil, fmt.Errorf("remote: %s is damaged, so it is not known which approvals were used already", path)
	}
	return g, nil
}

// Check accepts an approval once. Only after this has returned nil may anything be done.
func (g *Gate) Check(a Approval) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if now.Before(g.locked) {
		return errors.New("too many wrong approvals: try again later")
	}
	if !g.proven(a) {
		if g.wrong++; g.wrong >= maxWrong {
			g.wrong, g.locked = 0, now.Add(lockFor)
		}
		return errors.New("the approval is not valid")
	}
	g.wrong = 0
	if d := now.Sub(time.UnixMilli(a.At)); d > Valid || d < -Valid {
		return errors.New("the approval is too old, or the clocks differ by more than 5 minutes")
	}
	if a.At <= g.last[a.Approver] {
		return errors.New("this or a later approval was used already")
	}
	if err := g.cfg.allows(a); err != nil {
		return err
	}
	return g.remember(a)
}

func (g *Gate) proven(a Approval) bool {
	if strings.ContainsAny(a.Approver+a.Action+a.Target, "\n\r\x00") {
		return false
	}
	for _, p := range g.cfg.Approvers {
		if p.Name != a.Approver || p.Secret == "" { // a computer's key opens sessions, and nothing else
			continue
		}
		proof, err := hex.DecodeString(a.Proof)
		if err != nil {
			return false
		}
		secret, err := decodeSecret(p.Secret)
		return err == nil && hmac.Equal(proof, mac(secret, a.message(g.endpoint)))
	}
	return false
}

// allows says whether the config lists what was approved.
func (c Config) allows(a Approval) error {
	switch a.Action {
	case Restart:
		for _, s := range c.Services {
			if s == a.Target {
				return nil
			}
		}
	case Run:
		if _, ok := c.Commands[a.Target]; ok {
			return nil
		}
	case Reboot:
		if c.Reboot && a.Target == "" {
			return nil
		}
	}
	return errors.New("this agent's config does not allow that")
}

// remember writes the approval down before anything is done with it. If that fails, nothing is.
func (g *Gate) remember(a Approval) error {
	next := map[string]int64{}
	for k, v := range g.last {
		next[k] = v
	}
	next[a.Approver] = a.At
	b, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := durable(g.path, b); err != nil {
		return fmt.Errorf("cannot write down that the approval was used: %w", err)
	}
	g.last = next
	return nil
}

func durable(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path)) // or the new name may be gone after a power cut, or the reboot just approved
}

func mac(secret, message []byte) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write(message)
	return h.Sum(nil)
}

// NewSecret makes the secret that a phone and one agent share, in groups that are easy to type.
func NewSecret() (string, error) {
	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	s := b32.EncodeToString(b)
	var out []string
	for i := 0; i < len(s); i += 4 {
		out = append(out, s[i:min(i+4, len(s))])
	}
	return strings.Join(out, "-"), nil
}
