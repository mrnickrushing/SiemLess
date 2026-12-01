package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/devconf"
	"github.com/mrnickrushing/siemless/agent/internal/flow"
)

const netflow5 = "000500010000000000000000000000000000000000000000c0a801325db8d822000000000000000000000003000005dc0000000000000000c73801bb000206000000000000000000"

func TestTrafficIsReportedOnceItArrives(t *testing.T) {
	a, calls := rig(t, "192.168.1.0/24")
	a.cfg.Flows = &flow.Config{Listen: []string{"127.0.0.1:1"}, Exporters: []string{"192.168.1.1"}}
	tr := newTraffic(a.net)
	packet, _ := hex.DecodeString(netflow5)
	tr.report(time.Now()) // nothing to say
	if got := calls(); len(got) != 0 {
		t.Fatal(got)
	}
	tr.c.Take(netip.MustParseAddr("192.168.1.1"), packet)
	a.net.isolated.Store(true)
	tr.c.Take(netip.MustParseAddr("192.168.1.1"), packet)
	tr.report(time.Now().Add(time.Minute))
	if got := calls(); len(got) != 0 || len(tr.unsent) != 1 {
		t.Fatal("sent while isolated", got)
	}
	a.net.isolated.Store(false)
	tr.report(time.Now().Add(2 * time.Minute))
	got := calls()
	if len(got) != 1 || got[0].path != "/network/traffic" || len(tr.unsent) != 0 {
		t.Fatal(got)
	}
	b, _ := json.Marshal(got[0].body)
	var r client.TrafficReport
	if err := json.Unmarshal(b, &r); err != nil || len(r.ID) != 32 || r.Seconds < 59 || len(r.Exporters) != 1 || r.Exporters[0].Out != 1500 {
		t.Error(string(b), err)
	}
	if strings.Contains(string(b), "93.184.216.34") {
		t.Error("tells whom a device talks to")
	}
	if a.capabilities()["flows"] != true {
		t.Error(a.capabilities())
	}
}

func TestWhatCannotBeDeliveredIsBounded(t *testing.T) {
	a, _ := rig(t, "192.168.1.0/24")
	a.cfg.Flows = &flow.Config{Listen: []string{"127.0.0.1:1"}, Exporters: []string{"192.168.1.1"}}
	tr := newTraffic(a.net)
	a.api.Base = "http://127.0.0.1:1"
	packet, _ := hex.DecodeString(netflow5)
	for i := 1; i < maxUnsent+10; i++ {
		tr.c.Take(netip.MustParseAddr("192.168.1.1"), packet)
		tr.report(tr.last.Add(trafficEvery))
	}
	if len(tr.unsent) != maxUnsent {
		t.Error(len(tr.unsent))
	}
}

func TestOnlyListedDevicesAreBackedUp(t *testing.T) {
	a, calls := rig(t, "192.168.1.0/24")
	if a.net.configs != nil || a.capabilities()["configs"] != false {
		t.Fatal("backs up without being told to")
	}
	a.cfg.Configs = []devconf.Device{{Address: "192.168.1.2", Type: "ios"}, {Address: "10.0.0.1", Type: "ios"}}
	a.net = newNetwork(a)
	c := a.net.configs
	var fetched []string
	answer, fail := "hostname a\n", error(nil)
	c.fetch = func(_ context.Context, d devconf.Device, ip netip.Addr) (string, error) {
		fetched = append(fetched, ip.String())
		return answer, fail
	}
	ctx := context.Background()
	for _, bad := range []string{"192.168.1.3", "8.8.8.8", "", "192.168.1.2 ", "10.0.0.1"} { // the last is listed, but outside the networks
		if err := c.now(ctx, bad); err == nil {
			t.Error("asked for", bad)
		}
	}
	if len(fetched) != 0 || len(calls()) != 0 {
		t.Fatal(fetched, calls())
	}
	if err := c.now(ctx, "192.168.1.2"); err != nil {
		t.Fatal(err)
	}
	fail = errors.New("the device did not answer")
	if err := c.now(ctx, "192.168.1.2"); err != nil {
		t.Fatal(err)
	}
	got := calls()
	if len(got) != 2 || got[0].path != "/network/config" || got[0].body["text"] != answer || got[1].body["error"] != "the device did not answer" || got[1].body["text"] != nil {
		t.Fatal(got)
	}
	a.net.isolated.Store(true)
	if err := c.now(ctx, "192.168.1.2"); err == nil || len(calls()) != 2 {
		t.Error("reported while isolated")
	}
	if a.capabilities()["configs"] != true {
		t.Error(a.capabilities())
	}
}

func TestBackUpNowIsACommand(t *testing.T) {
	a, calls := rig(t, "192.168.1.0/24")
	a.net.start(context.Background(), a, client.Command{ID: "c1", Kind: "net_config", Params: map[string]any{"target": "192.168.1.2"}})
	if got := calls(); len(got) != 1 || !strings.Contains(got[0].path, "c1/result") || got[0].body["ok"] != false {
		t.Fatal(got)
	}
}
