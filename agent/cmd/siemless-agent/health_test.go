package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/mrnickrushing/siemless/agent/internal/snmp"
)

func TestSNMPOnlyReachesListedNetworksAndKeepsItsCredentials(t *testing.T) {
	a, calls := rig(t, "192.168.1.0/24")
	cred := snmp.Credential{Community: "s3cret-community", Devices: []string{"10.0.0.1", "8.8.8.8", "127.0.0.1"}, Port: 1}
	a.cfg.SNMP = []snmp.Credential{cred}
	h := newHealth(a.net)
	h.poll(context.Background())
	if got := calls(); len(got) != 0 {
		t.Fatal("contacted something outside the local list", got)
	}
	h.device(context.Background(), netip.MustParseAddr("127.0.0.1"), cred, true) // nothing listens there
	got := calls()
	if len(got) != 1 || got[0].path != "/network/health" || got[0].body["ip"] != "127.0.0.1" || got[0].body["error"] == "" {
		t.Fatal(got)
	}
	if b, _ := json.Marshal(got[0].body); strings.Contains(string(b), "s3cret") {
		t.Fatal(string(b))
	}
	if !h.unmapd[netip.MustParseAddr("127.0.0.1")] {
		t.Error("the map will not be asked for again")
	}
	if a.capabilities()["snmp"] != true {
		t.Error(a.capabilities())
	}
}
