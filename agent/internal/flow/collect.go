package flow

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

// Config says where to listen and whom to listen to. Without it, nothing listens.
type Config struct {
	Listen    []string          `json:"listen"`    // addresses of this host with a port, like 192.168.1.5:2055
	Exporters []string          `json:"exporters"` // routers and switches inside the networks
	Sampling  map[string]uint64 `json:"sampling,omitempty"`
	Peers     bool              `json:"peers,omitempty"` // also tell the server whom devices talk to
}

func (c Config) Validate(allow netscan.Allow) error {
	if len(c.Listen) == 0 || len(c.Listen) > 4 {
		return errors.New(`flows: give one to four addresses to listen on, like "192.168.1.5:2055"`)
	}
	for _, l := range c.Listen {
		a, err := netip.ParseAddrPort(l)
		if err != nil || a.Port() == 0 || !a.Addr().Is4() {
			return fmt.Errorf("flows: %q is not an address with a port, like 192.168.1.5:2055", l)
		}
	}
	if len(c.Exporters) == 0 || len(c.Exporters) > 8 {
		return errors.New("flows: list one to eight exporters")
	}
	seen := map[netip.Addr]bool{}
	for _, e := range c.Exporters {
		ip, err := allow.Address(e)
		if err != nil {
			return fmt.Errorf("flows: %w", err)
		}
		if seen[ip] {
			return fmt.Errorf("flows: %s is listed twice", ip)
		}
		seen[ip] = true
	}
	for e, n := range c.Sampling {
		ip, err := netip.ParseAddr(e)
		if err != nil || !seen[ip] {
			return fmt.Errorf("flows: sampling names %s, which is not an exporter", e)
		}
		if n < 1 || n > maxRate {
			return errors.New("flows: sampling is one in 1 to 1048576 packets")
		}
	}
	return nil
}

type exporter struct {
	decoder *Decoder
	sum     *Sum
}

// Collector listens for the exporters in the config and to nobody else.
type Collector struct {
	mu        sync.Mutex
	exporters map[netip.Addr]*exporter
	Paused    func() bool
	Home      func(netip.Addr) error // nil: this machine does not travel
	strangers atomic.Uint64
}

func NewCollector(c Config, allow netscan.Allow) *Collector {
	out := &Collector{exporters: map[netip.Addr]*exporter{}, Paused: func() bool { return false }}
	for _, e := range c.Exporters {
		if ip, err := allow.Address(e); err == nil {
			out.exporters[ip] = &exporter{NewDecoder(c.Sampling[e]), NewSum(allow, c.Peers)}
		}
	}
	return out
}

// Listen receives on one address until the context ends.
func (c *Collector) Listen(ctx context.Context, address string) error {
	conn, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", address)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	if u, ok := conn.(*net.UDPConn); ok {
		_ = u.SetReadBuffer(1 << 20)
	}
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && (ne.Timeout() || n > 0) {
				continue
			}
			return err
		}
		if u, ok := from.(*net.UDPAddr); ok {
			c.Take(u.AddrPort().Addr().Unmap(), buf[:n])
		}
	}
}

// Take handles one packet. Only listed exporters get as far as the decoder.
func (c *Collector) Take(from netip.Addr, b []byte) {
	e := c.exporters[from]
	if e == nil {
		c.strangers.Add(1)
		return
	}
	if c.Paused() || c.Home != nil && c.Home(from) != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e.sum.packets++
	records, err := e.decoder.Decode(b)
	if err != nil {
		e.sum.bad++
	}
	for _, r := range records {
		e.sum.Add(r)
	}
}

// Flush returns a report for every exporter that sent something since the last one.
func (c *Collector) Flush() []Report {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Report
	for ip, e := range c.exporters {
		if e.sum.packets > 0 {
			out = append(out, e.sum.Flush(ip.String(), e.decoder))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Exporter < out[j].Exporter })
	return out
}
