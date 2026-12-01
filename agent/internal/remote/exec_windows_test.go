package remote

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDoOnWindows(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := system("cmd.exe")
	out, err := Do(ctx, [][]string{{cmd, "/c", "echo", "hello"}})
	if err != nil || !strings.Contains(out, "hello") {
		t.Fatalf("%q %v", out, err)
	}
	if out, err = Do(ctx, [][]string{{cmd, "/c", "exit", "3"}, {cmd, "/c", "echo", "second"}}); err == nil || strings.Contains(out, "second") {
		t.Fatalf("%q %v", out, err)
	}
	for _, s := range append(restartSteps("nginx"), rebootSteps()...) {
		if !strings.HasSuffix(strings.ToLower(s[0]), ".exe") || s[0][1] != ':' {
			t.Fatal(s)
		}
	}
}
