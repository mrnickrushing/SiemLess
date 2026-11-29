// Package fim is file integrity monitoring: hash watched files, report changes.
package fim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	MaxFiles    = 5000
	MaxFileSize = 64 << 20
)

// Scan hashes every regular file under the given paths (files or directories).
func Scan(paths []string) map[string]string {
	out := map[string]string{}
	for _, root := range paths {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || len(out) >= MaxFiles {
				return nil
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			if h, ok := hashFile(p); ok {
				out[p] = h
			}
			return nil
		})
	}
	return out
}

func hashFile(p string) (string, bool) {
	f, err := os.Open(p)
	if err != nil {
		return "", false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() > MaxFileSize {
		return "", false
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil)), true
}

type Change struct {
	Agent    string `json:"siemless_agent"`
	Time     string `json:"time"`
	Host     string `json:"host"`
	Path     string `json:"path"`
	Action   string `json:"action"` // created | modified | deleted
	SHA256   string `json:"sha256,omitempty"`
	Previous string `json:"previous_sha256,omitempty"`
}

// Diff compares a new scan with the baseline. An empty baseline (first run) reports nothing.
func Diff(old, cur map[string]string, host string, now time.Time) []Change {
	if len(old) == 0 {
		return nil
	}
	var out []Change
	ts := now.UTC().Format(time.RFC3339)
	for p, h := range cur {
		prev, ok := old[p]
		switch {
		case !ok:
			out = append(out, Change{Agent: "fim", Time: ts, Host: host, Path: p, Action: "created", SHA256: h})
		case prev != h:
			out = append(out, Change{Agent: "fim", Time: ts, Host: host, Path: p, Action: "modified", SHA256: h, Previous: prev})
		}
	}
	for p, h := range old {
		if _, ok := cur[p]; !ok {
			out = append(out, Change{Agent: "fim", Time: ts, Host: host, Path: p, Action: "deleted", Previous: h})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Lines renders changes as JSON lines for /ingest/lines.
func Lines(changes []Change) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		b, _ := json.Marshal(c)
		out = append(out, string(b))
	}
	return out
}
