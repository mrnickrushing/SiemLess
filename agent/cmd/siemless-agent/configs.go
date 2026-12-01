package main

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/devconf"
	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

const (
	configsEvery = time.Hour
	configsFirst = 2 * time.Minute
)

// configs backs up the devices in the local config. The server can ask for one of them now, and for nothing else.
type configs struct {
	n     *network
	store *devconf.Store
	one   chan struct{} // one login at a time
	fetch func(context.Context, devconf.Device, netip.Addr) (string, error)
}

func newConfigs(n *network) *configs {
	if len(n.a.cfg.Configs) == 0 {
		return nil
	}
	c := &configs{n: n, one: make(chan struct{}, 1)}
	c.fetch = func(ctx context.Context, d devconf.Device, ip netip.Addr) (string, error) {
		if c.store == nil {
			s, err := devconf.Open(n.a.cfg.Backups())
			if err != nil {
				n.a.fail("backups", err)
				return "", errors.New("the backup could not be stored on the agent's host")
			}
			c.store = s
		}
		return c.store.Backup(ctx, d, ip)
	}
	return c
}

func (c *configs) loop(ctx context.Context) {
	wait := configsFirst
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = configsEvery
		for _, d := range c.n.a.cfg.Configs {
			if ctx.Err() != nil || c.n.isolated.Load() {
				break
			}
			c.one <- struct{}{}
			if err := c.device(ctx, d); err != nil && !errors.Is(err, netscan.ErrAway) {
				c.n.a.fail("config report", err)
			}
			<-c.one
		}
	}
}

// now backs up one device because somebody asked.
func (c *configs) now(ctx context.Context, target string) error {
	for _, d := range c.n.a.cfg.Configs {
		if d.Address != target {
			continue
		}
		select {
		case c.one <- struct{}{}:
		case <-time.After(20 * time.Second):
			return errBusy
		case <-ctx.Done():
			return ctx.Err()
		}
		defer func() { <-c.one }()
		return c.device(ctx, d)
	}
	return errors.New("this agent does not back up that device")
}

func (c *configs) device(ctx context.Context, d devconf.Device) error {
	ip, err := c.n.allow.Address(d.Address) // checked again, right before it is contacted
	if err != nil {
		return err
	}
	if err := c.n.home.OK(ip); err != nil {
		return err
	}
	here, stop := c.n.home.While(ctx, ip)
	defer stop()
	r := client.ConfigReport{IP: ip.String(), Type: d.Type}
	r.Text, err = c.fetch(here, d, ip)
	if away := c.n.home.OK(ip); away != nil || errors.Is(context.Cause(here), netscan.ErrAway) {
		return netscan.ErrAway // the answer says nothing about the device
	}
	if ctx.Err() != nil || c.n.isolated.Load() {
		return errors.New("stopped") // the answer says nothing about the device
	}
	if err != nil {
		r.Text, r.Error = "", err.Error()
	}
	return c.n.a.api.Config(r)
}
