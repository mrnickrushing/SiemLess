//go:build !windows

package remote

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSteps(t *testing.T) {
	c := Config{Services: []string{"nginx"}, Reboot: true, Commands: map[string][]string{"disk": {"/bin/df", "-h; id"}}}
	for _, x := range []struct {
		a    Approval
		want [][]string
	}{{Approval{Action: Restart, Target: "nginx"}, [][]string{{"systemctl", "--no-ask-password", "restart", "--", "nginx"}}},
		{Approval{Action: Run, Target: "disk"}, [][]string{{"/bin/df", "-h; id"}}},
		{Approval{Action: Restart, Target: "ssh"}, nil}, {Approval{Action: Run, Target: "/bin/sh"}, nil}, {Approval{Action: "x"}, nil}} {
		got, err := c.Steps(x.a)
		if !reflect.DeepEqual(got, x.want) || (err == nil) != (x.want != nil) {
			t.Error(x.a, got, err)
		}
	}
}

func TestDo(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIEMLESS_LEAK", "secret")
	t.Setenv("PATH", t.TempDir())
	out, err := Do(ctx, [][]string{{"/bin/sh", "-c", `echo "$1; $SIEMLESS_LEAK|$PATH"`, "x", "$(id)"}})
	if err != nil || out != "$(id); |/usr/sbin:/usr/bin:/sbin:/bin\n" {
		t.Fatalf("%q %v", out, err)
	}
	mark := filepath.Join(t.TempDir(), "ran")
	out, err = Do(ctx, [][]string{{"/bin/sh", "-c", "echo no; exit 3"}, {"/usr/bin/touch", mark}})
	if err == nil || out != "no\n" {
		t.Fatal(out, err)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("went on after a failure")
	}
	if _, err := Do(ctx, [][]string{{"no-such-program-here"}}); err == nil {
		t.Fatal("found")
	}
	out, _ = Do(ctx, [][]string{{"/bin/sh", "-c", `printf '\033]0;x\007ok\r\n\302\233'; head -c 100000 /dev/zero | tr '\0' x; echo; echo end`}})
	if len(out) > maxOutput+100 || !strings.HasSuffix(out, "\nend\n") || !strings.HasPrefix(out, "(the beginning") || strings.ContainsAny(out, "\x1b\x07\r\u009b") {
		t.Fatalf("%d %.60q", len(out), out)
	}
}

func TestStopsWhatItStarted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	pid := filepath.Join(t.TempDir(), "pid")
	start := time.Now()
	if _, err := Do(ctx, [][]string{{"/bin/sh", "-c", "sleep 60 & echo $! > " + pid + "; wait"}}); err == nil {
		t.Fatal("not stopped")
	}
	if time.Since(start) > 4*time.Second {
		t.Fatal("slow")
	}
	b, _ := os.ReadFile(pid)
	for i := 0; i < 40; i++ {
		s, err := os.ReadFile("/proc/" + strings.TrimSpace(string(b)) + "/stat")
		if err != nil || strings.Contains(string(s), ") Z ") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("its child is still running")
}
