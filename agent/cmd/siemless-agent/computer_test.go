package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/computer"
)

func TestTheComputerIsOnlyReadIfItsConfigSaysSo(t *testing.T) {
	a, _ := rig(t, "192.168.1.0/24")
	if c := a.capabilities(); c["computer"] != false || c["apps"] != false || newApps(a) != nil {
		t.Error(c)
	}
	a.cfg.Computer = &computer.Config{}
	if c := a.capabilities(); c["computer"] != true || c["apps"] != false {
		t.Error(c)
	}
}

func TestComputerReport(t *testing.T) {
	a, calls := rig(t, "192.168.1.0/24")
	a.cfg.InternetTargets = nil
	size := 2 << 20
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(make([]byte, size)) }))
	defer s.Close()
	a.cfg.Computer = &computer.Config{AlwaysOn: true, SpeedURL: s.URL}
	c := newComputer(a)
	c.rt = s.Client().Transport
	body := func(x any) computer.Report {
		var r computer.Report
		b, _ := json.Marshal(x)
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	c.round(context.Background())
	got := calls()
	if len(got) != 1 || got[0].path != "/computer" {
		t.Fatal(got)
	}
	if r := body(got[0].body); !r.AlwaysOn || r.MemTotal == 0 || r.Way == nil || r.Way.InternetMS != nil || r.Mbps != nil || len(r.Processes) != 0 || r.Wifi != nil {
		t.Errorf("%+v", r)
	}
	// Isolated, it still reports, but contacts nothing else.
	c.speedAt = time.Time{}
	a.isolated.Store(true)
	c.round(context.Background())
	got = calls()
	if r := body(got[len(got)-1].body); r.Way != nil || r.Mbps != nil || r.MemTotal == 0 {
		t.Errorf("%+v", r)
	}
	a.isolated.Store(false)
	// What was measured is kept until it arrives, and then reported once.
	url := a.api.Base
	a.api.Base = "http://127.0.0.1:1"
	c.round(context.Background())
	if c.mbps == nil {
		t.Fatal("not measured")
	}
	a.api.Base = url
	for i, want := range []bool{true, false} {
		c.round(context.Background())
		got = calls()
		if r := body(got[len(got)-1].body); (r.Mbps != nil) != want {
			t.Error(i, r.Mbps)
		}
	}
	if newComputer(a).speedAt.Add(speedEvery).Before(time.Now().Add(speedFirst - time.Minute)) {
		t.Error("measures right after the start")
	}
}

func TestAppsAreReportedOnceTheyArrive(t *testing.T) {
	a, calls := rig(t, "192.168.1.0/24")
	p := filepath.Join(t.TempDir(), "dns.log")
	a.cfg.DNSLogs = []string{p}
	w := newApps(a)
	if w == nil || a.capabilities()["apps"] != true {
		t.Fatal("does not watch")
	}
	ctx := context.Background()
	w.round(ctx)
	if got := calls(); len(got) != 0 {
		t.Error("nothing to say", got)
	}
	_ = os.WriteFile(p, []byte("query[A] slack.com from 192.168.1.5\nquery[A] clinic.example from 192.168.1.5\n"), 0o600)
	w.cache = func(context.Context) ([]string, error) { return []string{"claude.ai\r", "clinic.example\r"}, nil }
	url := a.api.Base
	a.api.Base = "http://127.0.0.1:1"
	w.round(ctx)
	a.api.Base = url
	w.cache = func(context.Context) ([]string, error) { return nil, errors.New("no") }
	w.round(ctx)
	got := calls()
	if len(got) != 1 {
		t.Fatal(got)
	}
	b, _ := json.Marshal(got[0].body)
	if got[0].path != "/apps" || !strings.Contains(string(b), `{"app":"claude"}`) || !strings.Contains(string(b), `{"app":"slack","device":"192.168.1.5"}`) ||
		strings.Contains(string(b), "clinic") {
		t.Error(string(b))
	}
	w.round(ctx)
	if len(calls()) != 1 {
		t.Error("reported twice")
	}
}
