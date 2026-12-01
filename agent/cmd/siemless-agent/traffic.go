package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/flow"
)

const (
	trafficEvery = 5 * time.Minute
	maxUnsent    = 24 // two hours
	listenAgain  = 30 * time.Second
)

type unsent struct {
	report client.TrafficReport
	at     time.Time
}

// traffic listens for the exporters in the local config and reports what they counted.
type traffic struct {
	n      *network
	c      *flow.Collector
	last   time.Time
	unsent []unsent
}

func newTraffic(n *network) *traffic {
	c := flow.NewCollector(*n.a.cfg.Flows, n.allow)
	c.Paused = n.isolated.Load
	c.Home = n.home.OK
	return &traffic{n: n, c: c, last: time.Now()}
}

func (t *traffic) loop(ctx context.Context) {
	for _, address := range t.n.a.cfg.Flows.Listen {
		go func() {
			for ctx.Err() == nil { // the address may not be there yet when the host starts
				log.Printf("listening for traffic summaries on %s", address)
				if err := t.c.Listen(ctx, address); err != nil {
					t.n.a.fail("flows", err)
				}
				select {
				case <-ctx.Done():
				case <-time.After(listenAgain):
				}
			}
		}()
	}
	tick := time.NewTicker(trafficEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.report(time.Now())
		}
	}
}

func (t *traffic) report(now time.Time) {
	found := t.c.Flush()
	seconds := int(now.Sub(t.last).Seconds())
	t.last = now
	if len(found) > 0 && seconds > 0 {
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			t.n.a.fail("flows", err)
			return
		}
		t.unsent = append(t.unsent, unsent{client.TrafficReport{ID: hex.EncodeToString(id), Seconds: min(seconds, 3600),
			Peers: t.n.a.cfg.Flows.Peers, Exporters: found}, now})
		if len(t.unsent) > maxUnsent {
			t.unsent = t.unsent[len(t.unsent)-maxUnsent:]
		}
	}
	for len(t.unsent) > 0 && !t.n.isolated.Load() {
		u := t.unsent[0]
		u.report.Age = max(0, int(time.Since(u.at).Seconds()))
		if err := t.n.a.api.Traffic(u.report); err != nil {
			t.n.a.fail("traffic report", err)
			var he *client.HTTPError
			if !errors.As(err, &he) || he.Status < 400 || he.Status >= 500 || he.Status == 429 || he.Status == 408 {
				return // later
			}
		}
		t.unsent = t.unsent[1:]
	}
}

var errBusy = fmt.Errorf("this agent is busy")
