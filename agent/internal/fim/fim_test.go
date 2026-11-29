package fim

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestScanAndDiff(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "passwd"), filepath.Join(dir, "sub", "sudoers")
	os.MkdirAll(filepath.Dir(b), 0o700)
	os.WriteFile(a, []byte("root:x:0:0\n"), 0o600)
	os.WriteFile(b, []byte("root ALL=(ALL) ALL\n"), 0o600)
	base := Scan([]string{dir, filepath.Join(dir, "missing")})
	if len(base) != 2 {
		t.Fatalf("scan: %v", base)
	}
	if Diff(nil, base, "h", time.Now()) != nil {
		t.Fatal("first scan must not report changes")
	}
	os.WriteFile(a, []byte("root:x:0:0\nevil:x:0:0\n"), 0o600)
	os.Remove(b)
	c := filepath.Join(dir, "new")
	os.WriteFile(c, []byte("x"), 0o600)
	changes := Diff(base, Scan([]string{dir}), "web01", time.Now())
	got := map[string]string{}
	for _, ch := range changes {
		got[filepath.Base(ch.Path)] = ch.Action
	}
	if got["passwd"] != "modified" || got["sudoers"] != "deleted" || got["new"] != "created" {
		t.Fatalf("diff: %v", got)
	}
	line := Lines(changes)[0]
	if !strings.Contains(line, `"siemless_agent":"fim"`) || !strings.Contains(line, `"host":"web01"`) {
		t.Fatalf("event line: %s", line)
	}
}
