package tail

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadNewCompleteLinesTruncationAndMissing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "auth.log")
	if l, off, err := ReadNew(p, 0); err != nil || l != nil || off != 0 {
		t.Fatalf("missing file: %v %v %v", l, off, err)
	}
	os.WriteFile(p, []byte("one\ntwo\npart"), 0o600)
	lines, off, _ := ReadNew(p, 0)
	if len(lines) != 2 || lines[1] != "two" || off != 8 {
		t.Fatalf("got %q off=%d", lines, off)
	}
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("ial\r\nthree\n")
	f.Close()
	lines, off, _ = ReadNew(p, off)
	if len(lines) != 2 || lines[0] != "partial" || lines[1] != "three" {
		t.Fatalf("partial line not completed: %q", lines)
	}
	os.WriteFile(p, []byte("rotated\n"), 0o600) // smaller than the offset: rotated
	lines, _, _ = ReadNew(p, off)
	if len(lines) != 1 || lines[0] != "rotated" {
		t.Fatalf("rotation not detected: %q", lines)
	}
}
