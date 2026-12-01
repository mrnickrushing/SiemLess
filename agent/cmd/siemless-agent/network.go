package main

import (
	"context"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

const (
	watchEvery  = time.Minute
	scanLimit   = 20 * time.Minute
	maxChecks   = 100
	maxOutages  = 50
	toolsAtOnce = 2
)

// network is the probe: discovery, watching and tools for the networks in the local config.
type network struct {
	a        *agent
	allow    netscan.Allow
	home     *netscan.Home // where those may be contacted from
	isolated atomic.Bool
	scanning atomic.Bool
	tools    chan struct{}
	configs  *configs // nil unless the config lists devices to back up

	plan     client.NetworkPlan
	downFrom time.Time
	outages  []client.Outage
}

func newNetwork(a *agent) *network {
	allow, home, err := netscan.ParseNetworks(a.cfg.Networks) // already validated with the config
	if err != nil || len(allow) == 0 {
		return nil
	}
	n := &network{a: a, allow: allow, home: home, tools: make(chan struct{}, toolsAtOnce)}
	n.isolated.Store(a.st.Isolated)
	n.configs = newConfigs(n)
	return n
}

func (n *network) loop(ctx context.Context) {
	for ctx.Err() == nil {
		if !n.isolated.Load() { // an isolated host reaches nothing, so everything would look down
			n.round(ctx)
		}
		select {
		case <-ctx.Done():
		case <-time.After(watchEvery):
		}
	}
}

func (n *network) round(ctx context.Context) {
	// The server asks for nothing in networks it is not told about, and a report keeps it from thinking this agent is gone.
	r := client.NetworkReport{Networks: n.home.Here(n.allow).Strings(), Checks: []client.CheckResult{}}
	away := n.home.Guarded() && len(r.Networks) == 0
	if away {
		n.downFrom = time.Time{} // somebody else's internet connection is of no interest
	}
	if targets := n.a.cfg.InternetTargets; len(targets) > 0 && !away {
		now := time.Now().UTC()
		up, took := netscan.Online(ctx, targets)
		if ctx.Err() != nil {
			return
		}
		if n.home.Away(n.allow) { // left just now, so the next round tells
			n.downFrom = time.Time{}
			return
		}
		n.note(up, now)
		r.Internet = &client.Internet{Up: up, LatencyMS: took, Outages: append([]client.Outage{}, n.outages...)}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, c := range n.plan.Checks {
		if i >= maxChecks {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			up, took, err := netscan.Check(ctx, n.allow, n.home, c.IP, c.Port)
			if err != nil {
				return // outside the local list, away, or stopping: no answer rather than a wrong one
			}
			mu.Lock()
			r.Checks = append(r.Checks, client.CheckResult{ID: c.ID, Up: up, LatencyMS: took})
			mu.Unlock()
		}()
	}
	wg.Wait()
	if ctx.Err() != nil || n.isolated.Load() {
		return // isolated while checking: the results say nothing about the devices
	}
	plan, err := n.a.api.Network(r)
	if err != nil {
		n.a.fail("network report", err)
		return
	}
	n.plan, n.outages = plan, nil
}

// note remembers outages until the server has heard about them, which it cannot while one lasts.
func (n *network) note(up bool, now time.Time) {
	switch {
	case !up && n.downFrom.IsZero():
		n.downFrom = now
	case up && !n.downFrom.IsZero():
		n.outages = append(n.outages, client.Outage{Start: n.downFrom, End: now})
		if len(n.outages) > maxOutages {
			n.outages = n.outages[len(n.outages)-maxOutages:]
		}
		n.downFrom = time.Time{}
	}
}

// start carries out a scan or a tool in the background and reports the outcome.
func (n *network) start(ctx context.Context, a *agent, c client.Command) {
	report := func(res client.Result) {
		if err := a.api.Report(c.ID, res); err != nil {
			a.fail("report", err)
		}
	}
	refuse := func(why string) {
		if id, _ := c.Params["scan_id"].(string); id != "" && c.Kind == "net_scan" {
			if err := a.api.ScanUpdate(id, client.ScanUpdate{Final: true, Error: why, Hosts: []netscan.Host{}}); err != nil {
				a.fail("scan report", err)
			}
		}
		report(client.Result{OK: false, Output: why})
	}
	if n == nil {
		refuse("this agent has no networks in its config")
		return
	}
	if n.isolated.Load() {
		refuse("this host is isolated")
		return
	}
	if c.Kind == "net_config" {
		target, _ := c.Params["target"].(string)
		if n.configs == nil {
			refuse("this agent backs up no configurations")
			return
		}
		go func() {
			if err := n.configs.now(ctx, target); err != nil {
				report(client.Result{OK: false, Output: err.Error()})
				return
			}
			report(client.Result{OK: true})
		}()
		return
	}
	ports := intList(c.Params["ports"])
	if c.Kind == "net_tool" {
		tool, _ := c.Params["tool"].(string)
		target, _ := c.Params["target"].(string)
		select {
		case n.tools <- struct{}{}:
		default:
			refuse("this agent is busy")
			return
		}
		go func() {
			defer func() { <-n.tools }()
			var out map[string]any
			var err error
			every, _ := c.Params["every"].(bool)
			if tool == "wifi" && !n.a.cfg.WiFi {
				err = errors.New("this agent's config does not say \"wifi\": true")
			} else if tool == "wifi" {
				var list []netscan.Station
				list, err = netscan.Stations(ctx)
				out = map[string]any{"stations": list}
			} else if tool == "inspect" {
				out, err = netscan.Inspect(ctx, n.allow, n.home, target, every)
			} else {
				out, err = netscan.Tool(ctx, n.allow, n.home, tool, target, ports)
			}
			if err == nil && n.isolated.Load() {
				err = errors.New("this host was isolated meanwhile")
			}
			if err != nil {
				report(client.Result{OK: false, Output: err.Error()})
				return
			}
			report(client.Result{OK: true, Details: out})
		}()
		return
	}
	id, _ := c.Params["scan_id"].(string)
	cidr, _ := c.Params["cidr"].(string)
	if !n.scanning.CompareAndSwap(false, true) {
		refuse("a scan is already running")
		return
	}
	go func() {
		defer n.scanning.Store(false)
		ctx, cancel := context.WithTimeout(ctx, scanLimit)
		defer cancel()
		hosts, err := netscan.Scan(ctx, n.allow, n.home, cidr, ports, func(done, total int) {
			_ = a.api.ScanUpdate(id, client.ScanUpdate{Scanned: done, Total: total, Hosts: []netscan.Host{}})
		})
		if err == nil && n.isolated.Load() {
			refuse("this host was isolated during the scan")
			return
		}
		if err != nil {
			refuse(err.Error())
			return
		}
		p, _ := n.allow.Network(cidr)
		total := len(netscan.Hosts(p))
		for try := 0; ; try++ { // losing a finished scan to one dropped connection would be a waste
			err = a.api.ScanUpdate(id, client.ScanUpdate{Scanned: total, Total: total, Final: true, Hosts: hosts})
			if err == nil || try == 2 || ctx.Err() != nil {
				break
			}
			time.Sleep(5 * time.Second)
		}
		if err != nil {
			a.fail("scan report", err)
			report(client.Result{OK: false, Output: "the results could not be delivered"})
			return
		}
		log.Printf("scanned %s: %d devices", cidr, len(hosts))
		report(client.Result{OK: true, Details: map[string]any{"devices": len(hosts)}})
	}()
}

func intList(v any) []int {
	var out []int
	list, _ := v.([]any)
	for _, x := range list {
		if f, ok := x.(float64); ok && f == float64(int(f)) {
			out = append(out, int(f))
		}
	}
	return out
}
