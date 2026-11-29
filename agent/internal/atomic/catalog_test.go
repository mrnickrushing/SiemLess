package atomic

import (
	"context"
	"strings"
	"testing"
)

func TestAtomicRequiresOptInAndKnownIDs(t *testing.T) {
	if _, err := Execute(context.Background(), "T1018-arp-cache", false); err == nil ||
		!strings.Contains(err.Error(), "--allow-atomic") {
		t.Fatalf("must refuse without opt-in: %v", err)
	}
	if _, err := Execute(context.Background(), "rm -rf /", true); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("must refuse unknown ids: %v", err)
	}
	for id, test := range Catalog {
		if id != test.ID || test.Technique == "" || test.Run == nil {
			t.Fatalf("bad catalog entry %q", id)
		}
	}
}
