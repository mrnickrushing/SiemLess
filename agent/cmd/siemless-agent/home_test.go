//go:build linux

package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/devconf"
	"github.com/mrnickrushing/siemless/agent/internal/flow"
	"github.com/mrnickrushing/siemless/agent/internal/netscan"
	"github.com/mrnickrushing/siemless/agent/internal/snmp"
)

// far is a network behind a router that this machine is certainly not next to.
var far = []netscan.Network{{CIDR: "10.255.254.0/24", Router: "10.255.254.1", MAC: "02:00:00:00:00:01"}}

func TestAwayTheAgentReportsInAndTouchesNothing(t *testing.T) {
	a, calls := rig(t)
	a.cfg.Networks = far
	a.cfg.InternetTargets = []string{"127.0.0.1:1"}
	a.cfg.SNMP = []snmp.Credential{{Devices: []string{"10.255.254.2"}, Community: "public"}}
	a.cfg.Configs = []devconf.Device{{Address: "10.255.254.2", Type: "ios", User: "u"}}
	a.net = newNetwork(a)
	if a.capabilities()["roams"] != true {
		t.Error("the server is not told that this machine travels")
	}
	a.net.plan = client.NetworkPlan{}
	a.net.plan.Checks = append(a.net.plan.Checks, struct {
		ID   string `json:"id"`
		IP   string `json:"ip"`
		Port int    `json:"port"`
	}{"d1", "10.255.254.2", 80})
	start := time.Now()
	a.net.round(context.Background())
	got := calls()
	if len(got) != 1 || got[0].path != "/network" {
		t.Fatalf("%+v", got)
	}
	if b := got[0].body; len(b["networks"].([]any)) != 0 || len(b["checks"].([]any)) != 0 || b["internet"] != nil {
		t.Errorf("reported %v", b)
	}
	newHealth(a.net).poll(context.Background())
	a.net.configs.fetch = func(context.Context, devconf.Device, netip.Addr) (string, error) {
		t.Error("logged in to a device")
		return "", nil
	}
	if err := a.net.configs.now(context.Background(), "10.255.254.2"); !errors.Is(err, netscan.ErrAway) {
		t.Errorf("backup: %v", err)
	}
	if len(calls()) != 1 {
		t.Errorf("more was reported: %+v", calls())
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %v: something was waited for", took)
	}
	f := newTrafficFor(a)
	f.c.Take(netip.MustParseAddr("10.255.254.1"), make([]byte, 72))
	if len(f.c.Flush()) != 0 {
		t.Error("counted traffic of another network")
	}
	if a.errors.Load() != 0 {
		t.Error("being away is not an error")
	}
}

func newTrafficFor(a *agent) *traffic {
	a.cfg.Flows = &flow.Config{Exporters: []string{"10.255.254.1"}, Listen: []string{"127.0.0.1:0"}}
	return newTraffic(a.net)
}

func TestAnAgentThatStaysDoesNotRoam(t *testing.T) {
	a, _ := rig(t, "192.168.1.0/24")
	if a.capabilities()["roams"] != false {
		t.Error("roams")
	}
	a, _ = rig(t)
	if a.capabilities()["roams"] != false {
		t.Error("roams without networks")
	}
}

func TestRemoteControlUsesTheSameRouterCheck(t *testing.T) {
	a, _ := rig(t)
	a.cfg.Networks = far
	a.net = newNetwork(a)
	if a.net.home == nil || !a.net.home.Guarded() {
		t.Fatal("no check")
	}
}
