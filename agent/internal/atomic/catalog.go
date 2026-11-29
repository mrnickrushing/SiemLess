// Package atomic holds the purple-team tests this agent can run. The code is
// compiled in: the server can only name a test id from this catalog, and the
// agent refuses every atomic command unless started with --allow-atomic.
// Each test is a benign emulation of one ATT&CK technique and cleans up after itself.
package atomic

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Test struct {
	ID        string
	Technique string
	OS        string
	Run       func(ctx context.Context) (string, error)
}

// Catalog ids must match backend/app/services/purple.py CATALOG (a backend test checks this).
var Catalog = map[string]Test{
	"T1018-arp-cache":       {ID: "T1018-arp-cache", Technique: "T1018", OS: "linux", Run: arpCache},
	"T1053.003-crontab":     {ID: "T1053.003-crontab", Technique: "T1053.003", OS: "linux", Run: crontab},
	"T1003.008-shadow-read": {ID: "T1003.008-shadow-read", Technique: "T1003.008", OS: "linux", Run: shadowRead},
}

// Execute runs a catalog test if allowed on this host.
func Execute(ctx context.Context, id string, allowed bool) (string, error) {
	if !allowed {
		return "", fmt.Errorf("atomic tests are disabled on this host (start the agent with --allow-atomic)")
	}
	t, ok := Catalog[id]
	if !ok {
		return "", fmt.Errorf("unknown atomic test %q", id)
	}
	if t.OS != runtime.GOOS {
		return "", fmt.Errorf("%s runs on %s, this host is %s", id, t.OS, runtime.GOOS)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return t.Run(ctx)
}

func run(ctx context.Context, argv ...string) (string, error) {
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	return string(out), err
}

// T1018: read the ARP / neighbour cache.
func arpCache(ctx context.Context) (string, error) {
	out, err := run(ctx, "ip", "neigh", "show")
	return fmt.Sprintf("ip neigh show: %d entries", strings.Count(out, "\n")), err
}

// T1053.003: install a (harmless, comment-only) crontab, then restore the previous one.
func crontab(ctx context.Context) (string, error) {
	previous, listErr := run(ctx, "crontab", "-l")
	hadCrontab := listErr == nil
	dir, err := os.MkdirTemp("", "siemless-atomic-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	job := filepath.Join(dir, "job.cron")
	content := "# SiemLess purple-team test T1053.003: this crontab is removed seconds later\n"
	if hadCrontab {
		content = previous + content
	}
	if err := os.WriteFile(job, []byte(content), 0o600); err != nil {
		return "", err
	}
	if out, err := run(ctx, "crontab", job); err != nil {
		return out, err
	}
	time.Sleep(2 * time.Second)
	if hadCrontab {
		restore := filepath.Join(dir, "restore.cron")
		if err := os.WriteFile(restore, []byte(previous), 0o600); err != nil {
			return "", err
		}
		if out, err := run(ctx, "crontab", restore); err != nil {
			return "restore failed: " + out, err
		}
		return "crontab installed and the previous one restored", nil
	}
	if out, err := run(ctx, "crontab", "-r"); err != nil {
		return "cleanup failed: " + out, err
	}
	return "crontab installed and removed", nil
}

// T1003.008: open /etc/shadow for reading (needs root). Nothing is read or sent.
func shadowRead(_ context.Context) (string, error) {
	f, err := os.Open("/etc/shadow")
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]byte, 1)
	if _, err := f.Read(buf); err != nil {
		return "", err
	}
	return "opened /etc/shadow (1 byte read, discarded)", nil
}
