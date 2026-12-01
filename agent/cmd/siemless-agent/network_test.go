package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/config"
	"github.com/mrnickrushing/siemless/agent/internal/netscan"
	"github.com/mrnickrushing/siemless/agent/internal/state"
)

type call struct {
	path string
	body map[string]any
}

func rig(t *testing.T, networks ...string) (*agent, func() []call) {
	t.Helper()
	var mu sync.Mutex
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := call{path: strings.TrimPrefix(r.URL.Path, "/api/v1/endpoints/self")}
		_ = json.NewDecoder(r.Body).Decode(&c.body)
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"checks":[]}`))
	}))
	t.Cleanup(srv.Close)
	api, err := client.New(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	st, _ := state.Load(t.TempDir() + "/state.json")
	a := &agent{cfg: config.Config{Networks: netscan.Plain(networks...)}, st: st, api: api}
	a.net = newNetwork(a)
	return a, func() []call { mu.Lock(); defer mu.Unlock(); return append([]call{}, calls...) }
}

func TestScansOutsideTheLocalListAreRefusedAndReported(t *testing.T) {
	a, calls := rig(t, "192.168.1.0/24")
	a.net.start(context.Background(), a, client.Command{ID: "c", Kind: "net_scan",
		Params: map[string]any{"scan_id": "s", "cidr": "10.0.0.0/24"}})
	for i := 0; i < 100 && len(calls()) < 2; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	got := calls()
	if len(got) != 2 || got[0].path != "/network/scans/s" || got[0].body["final"] != true ||
		!strings.Contains(got[0].body["error"].(string), "not in this agent's list") || got[1].body["ok"] != false {
		t.Fatal(got)
	}
}

func TestWithoutNetworksOrWhileIsolatedNothingRuns(t *testing.T) {
	a, calls := rig(t)
	if a.net != nil || a.capabilities()["network"] != false {
		t.Fatal("network features on without networks")
	}
	a.net.start(context.Background(), a, client.Command{ID: "c", Kind: "net_tool", Params: map[string]any{"tool": "dns", "target": "x"}})
	got := calls()
	if len(got) != 1 || got[0].body["ok"] != false {
		t.Fatal(got)
	}
	if _, sent := got[0].body["details"]; sent {
		t.Fatal("details are sent as null, which servers refuse")
	}
	b, calls := rig(t, "192.168.1.0/24")
	b.net.isolated.Store(true)
	b.net.start(context.Background(), b, client.Command{ID: "c", Kind: "net_tool", Params: map[string]any{"tool": "dns", "target": "x"}})
	if got := calls(); len(got) != 1 || !strings.Contains(got[0].body["output"].(string), "isolated") {
		t.Fatal(got)
	}
}

func TestOutagesAreKeptUntilReported(t *testing.T) {
	a, calls := rig(t, "192.168.1.0/24")
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, up := range []bool{true, false, false, true, true} {
		a.net.note(up, t0.Add(time.Duration(i)*time.Minute))
	}
	if len(a.net.outages) != 1 || a.net.outages[0].End.Sub(a.net.outages[0].Start) != 2*time.Minute {
		t.Fatal(a.net.outages)
	}
	a.net.round(context.Background())
	if got := calls(); len(got) != 1 || got[0].path != "/network" || len(a.net.outages) != 0 {
		t.Fatal(got, a.net.outages)
	}
}
