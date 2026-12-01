package main

import (
	"context"
	"net/http"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/cloudapps"
	"github.com/mrnickrushing/siemless/agent/internal/computer"
	"github.com/mrnickrushing/siemless/agent/internal/config"
	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

const (
	computerEvery = 2 * time.Minute
	speedEvery    = 6 * time.Hour
	speedFirst    = 10 * time.Minute // not while the computer is still starting
	appsEvery     = 5 * time.Minute
)

// computerHealth reports the state of this machine, if the local config says so.
type computerHealth struct {
	a       *agent
	r       *computer.Reader
	speedAt time.Time
	mbps    *float64 // measured, not yet reported
	rt      http.RoundTripper
}

func newComputer(a *agent) *computerHealth {
	// Its own connections: the ones to the server are reused, and may be pinned to its addresses.
	return &computerHealth{a: a, r: computer.NewReader(*a.cfg.Computer), speedAt: time.Now().Add(speedFirst - speedEvery),
		rt: &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second}}
}

func (c *computerHealth) loop(ctx context.Context) {
	c.r.Read(ctx) // the first reading is only what the next one is compared with
	wait := 15 * time.Second
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		c.round(ctx)
		wait = computerEvery
	}
}

func (c *computerHealth) round(ctx context.Context) {
	r := c.r.Read(ctx)
	if !c.a.isolated.Load() { // an isolated host reaches nothing but the server
		r.Way = way(ctx, c.a.cfg)
		c.speed(ctx, time.Now())
	}
	if ctx.Err() != nil {
		return
	}
	if c.a.isolated.Load() {
		r.Way = nil // isolated meanwhile
	}
	r.Mbps = c.mbps
	if err := c.a.api.Computer(r); err != nil {
		c.a.fail("computer report", err)
		return
	}
	c.mbps = nil
}

func way(ctx context.Context, cfg config.Config) *computer.Way {
	w := &computer.Way{}
	if ip, ok := computer.Gateway(); ok {
		if ms, ok := netscan.Gateway(ctx, ip); ok {
			w.GatewayMS = &ms
		}
	}
	if up, ms := netscan.Online(ctx, cfg.InternetTargets); up {
		w.InternetMS = &ms
	}
	return w
}

func (c *computerHealth) speed(ctx context.Context, now time.Time) {
	url := c.a.cfg.Computer.SpeedURL
	if url == "" || now.Sub(c.speedAt) < speedEvery {
		return
	}
	c.speedAt = now
	mbps, err := computer.Speed(ctx, url, c.rt)
	if err != nil {
		c.a.fail("speed", err)
		return
	}
	c.mbps = &mbps
}

// apps recognizes cloud apps in what this computer looked up, and in the logs of a DNS server on it.
type apps struct {
	a     *agent
	seen  *cloudapps.Seen
	logs  []*cloudapps.Log
	cache func(context.Context) ([]string, error) // nil unless the config asks for it
}

func watchesApps(cfg config.Config) bool {
	return len(cfg.DNSLogs) > 0 || (cfg.Computer != nil && cfg.Computer.Apps && cloudapps.CanReadCache)
}

func newApps(a *agent) *apps {
	allow, _, err := netscan.ParseNetworks(a.cfg.Networks) // dns_logs and a router to check exclude each other
	if err != nil || !watchesApps(a.cfg) {
		return nil
	}
	w := &apps{a: a, seen: cloudapps.NewSeen(allow)}
	for _, p := range a.cfg.DNSLogs {
		w.logs = append(w.logs, cloudapps.NewLog(p))
	}
	if a.cfg.Computer != nil && a.cfg.Computer.Apps && cloudapps.CanReadCache {
		w.cache = cloudapps.Cache
	}
	return w
}

func (w *apps) loop(ctx context.Context) {
	tick := time.NewTicker(appsEvery)
	defer tick.Stop()
	for {
		w.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (w *apps) round(ctx context.Context) {
	for _, l := range w.logs {
		if err := l.Read(w.seen); err != nil {
			w.a.fail("dns log", err)
		}
	}
	if w.cache != nil {
		names, err := w.cache(ctx)
		if err != nil {
			w.a.fail("dns cache", err)
		}
		for _, n := range names {
			w.seen.Name(n)
		}
	}
	if ctx.Err() != nil {
		return
	}
	uses := w.seen.Take()
	if len(uses) == 0 {
		return
	}
	if err := w.a.api.Apps(uses); err != nil {
		w.a.fail("apps report", err)
		w.seen.Return(uses)
	}
}
