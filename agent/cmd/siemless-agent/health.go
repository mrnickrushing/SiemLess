package main

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/snmp"
)

const (
	healthEvery  = 2 * time.Minute
	healthLimit  = 60 * time.Second // per device
	healthAtOnce = 8
	mapEvery     = 15 // rounds
)

type polled struct {
	health *snmp.Health
	at     time.Time
}

// health reads the devices in the local config over SNMP. The server has no say in which, or with what credentials.
type health struct {
	n      *network
	round  int
	mu     sync.Mutex
	last   map[netip.Addr]polled
	unmapd map[netip.Addr]bool // its part of the map is still missing
}

func newHealth(n *network) *health {
	return &health{n: n, last: map[netip.Addr]polled{}, unmapd: map[netip.Addr]bool{}}
}

func (h *health) loop(ctx context.Context) {
	tick := time.NewTicker(healthEvery)
	defer tick.Stop()
	for ctx.Err() == nil {
		if !h.n.isolated.Load() {
			h.poll(ctx)
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
}

func (h *health) poll(ctx context.Context) {
	mapped := h.round%mapEvery == 0
	h.round++
	var wg sync.WaitGroup
	sem := make(chan struct{}, healthAtOnce)
	for _, cred := range h.n.a.cfg.SNMP {
		for _, d := range cred.Devices {
			ip, err := h.n.allow.Address(d) // checked again, right before it is contacted
			if err != nil {
				continue
			}
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; wg.Done() }()
				h.device(ctx, ip, cred, mapped)
			}()
		}
	}
	wg.Wait()
}

func (h *health) device(ctx context.Context, ip netip.Addr, cred snmp.Credential, mapped bool) {
	h.mu.Lock()
	last := h.last[ip]
	mapped = mapped || h.unmapd[ip]
	h.mu.Unlock()

	if h.n.home.OK(ip) != nil { // somebody else's device must not be told the credential
		return
	}
	here, stop := h.n.home.While(ctx, ip)
	defer stop()
	limit, cancel := context.WithTimeout(here, healthLimit)
	defer cancel()
	r, at := client.HealthReport{IP: ip.String()}, time.Now()
	s, err := snmp.Dial(limit, ip, cred, func() error { return h.n.home.OK(ip) })
	if err == nil {
		r.Health, err = s.Collect(limit, last.health, at.Sub(last.at).Seconds(), mapped)
		s.Close()
	}
	if ctx.Err() != nil || h.n.isolated.Load() {
		return // stopping, or isolated meanwhile: the answer says nothing about the device
	}
	if here.Err() != nil || h.n.home.OK(ip) != nil {
		return // neither does it if this machine moved
	}
	if err != nil {
		r.Error = err.Error()
		if errors.Is(err, context.DeadlineExceeded) {
			r.Error = "the device took too long to answer"
		}
	}
	sent := h.n.a.api.Health(r)
	if sent != nil {
		h.n.a.fail("health report", sent)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.Health != nil {
		h.last[ip] = polled{r.Health, at}
	}
	h.unmapd[ip] = mapped && (r.Health == nil || sent != nil)
}
