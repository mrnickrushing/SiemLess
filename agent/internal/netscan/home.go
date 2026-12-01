package netscan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Network is one entry of the config's networks: "192.168.1.0/24", or the same with the router that has to be there:
// {"network": "192.168.1.0/24", "router": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff"}.
//
// The second form is for machines that travel: half the world's networks have the same addresses. It is an entry and not
// a setting of its own so that nothing can overlook it. An agent that does not know it does not start, and neither does
// one whose config has a typing error in it.
type Network struct {
	CIDR   string
	Router string
	MAC    string
}

// Plain are networks without a router to check.
func Plain(cidrs ...string) []Network {
	out := make([]Network, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, Network{CIDR: c})
	}
	return out
}

func (n *Network) UnmarshalJSON(b []byte) error {
	*n = Network{}
	if err := json.Unmarshal(b, &n.CIDR); err == nil && string(bytes.TrimSpace(b)) != "null" {
		return nil
	}
	var o struct {
		Network string `json:"network"`
		Router  string `json:"router"`
		MAC     string `json:"mac"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&o); err != nil {
		return fmt.Errorf("networks: an entry is a network, or one with network, router and mac: %w", err)
	}
	if o.Network == "" || o.Router == "" || o.MAC == "" {
		return errors.New("networks: an entry with a router needs network, router and mac")
	}
	*n = Network{o.Network, o.Router, o.MAC}
	return nil
}

// ErrAway means that this machine is somewhere else right now.
var ErrAway = errors.New("this machine is not behind the router that its config names for that network")

const (
	homeFresh = 2 * time.Second // how long an answer of the router counts, if nothing changed meanwhile
	homeWatch = 2 * time.Second
)

// site is this machine's own connection to the network a router is on.
type site struct {
	ifi   net.Interface
	local netip.Addr
	// changes counts how often the connection was lost or made. Joining another network does both. Empty if unknown:
	// then nothing is remembered.
	changes string
}

func (s site) same(o site) bool {
	return s.ifi.Index == o.ifi.Index && s.ifi.Name == o.ifi.Name && s.local == o.local && s.changes == o.changes &&
		bytes.Equal(s.ifi.HardwareAddr, o.ifi.HardwareAddr)
}

// world is what is asked about the machine and its surroundings.
type world struct {
	find  func(router netip.Addr) (site, error)
	ask   func(s site, router netip.Addr) (string, error) // the router's hardware address, freshly asked for
	via   func(ip netip.Addr) (netip.Addr, error)         // this machine's address on the way to ip
	clock func() time.Time
}

type router struct {
	w    world
	addr netip.Addr
	mac  string

	mu   sync.Mutex
	at   time.Time
	last site
	err  error
	told bool // the log has been told
	home bool // what it was told
}

// check returns where the router is, if it is the right one.
func (r *router) check() (site, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, err := r.w.find(r.addr)
	now := r.w.clock()
	if err == nil && s.changes != "" && r.fresh(now) && s.same(r.last) {
		return r.last, r.err
	}
	if err == nil {
		var mac string
		if mac, err = r.w.ask(s, r.addr); err == nil && mac != r.mac {
			err = fmt.Errorf("another device has the address %s here", r.addr)
		}
		if err == nil { // the answer is about this connection, unless that changed while waiting for it
			if again, ferr := r.w.find(r.addr); ferr != nil || !again.same(s) {
				err = errors.New("the connection changed")
			}
		}
	}
	r.at, r.last, r.err = r.w.clock(), s, nil
	if err != nil {
		r.err = ErrAway
	}
	if home := err == nil; !r.told || home != r.home {
		r.told, r.home = true, home
		if home {
			log.Printf("behind the router %s: the networks it stands for are in reach", r.addr)
		} else {
			log.Printf("not behind the router %s (%v): the networks it stands for are left alone", r.addr, err)
		}
	}
	return s, r.err
}

func (r *router) fresh(now time.Time) bool {
	return !r.at.IsZero() && fresh(now.Sub(r.at), now.Round(0).Sub(r.at.Round(0)))
}

// fresh wants both clocks to agree: the steady one stands still while a laptop sleeps, and the other one can be set.
func fresh(steady, wall time.Duration) bool {
	return steady >= 0 && steady < homeFresh && wall >= 0 && wall < homeFresh
}

type guard struct {
	net    netip.Prefix
	router *router
}

// Home knows which networks may only be touched behind a certain router. Nil, or without such networks, it allows all.
type Home struct{ guards []guard }

// ParseNetworks is ParseAllow with routers.
func ParseNetworks(list []Network) (Allow, *Home, error) {
	return parseNetworks(list, world{findSite, askRouter, routeFrom, time.Now}, CanCheckRouter)
}

func parseNetworks(list []Network, w world, can bool) (Allow, *Home, error) {
	var cidrs []string
	for _, n := range list {
		cidrs = append(cidrs, n.CIDR)
	}
	allow, err := ParseAllow(cidrs)
	if err != nil {
		return nil, nil, err
	}
	h, routers := &Home{}, map[string]*router{}
	for i, n := range list {
		if n.Router == "" && n.MAC == "" {
			continue
		}
		if !can {
			return nil, nil, errors.New("networks: the router can only be checked on Linux")
		}
		ip, err := netip.ParseAddr(n.Router)
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			return nil, nil, fmt.Errorf("networks: router %q is not a private IPv4 address", n.Router)
		}
		mac := cleanMAC(n.MAC)
		if mac == "" {
			return nil, nil, fmt.Errorf("networks: %q is not the hardware address of a router", n.MAC)
		}
		key := ip.String() + " " + mac
		if routers[key] == nil {
			routers[key] = &router{w: w, addr: ip, mac: mac}
		}
		for j, p := range allow {
			if j != i && p.Overlaps(allow[i]) { // an entry without a router would be a way around this one
				return nil, nil, fmt.Errorf("networks: %s and %s overlap, which one with a router must not", allow[i], p)
			}
		}
		h.guards = append(h.guards, guard{allow[i], routers[key]})
	}
	return allow, h, nil
}

// Guarded says whether any network has a router to check.
func (h *Home) Guarded() bool { return h != nil && len(h.guards) > 0 }

// OK returns nil if ip may be contacted from where this machine is. It is asked right before every contact.
func (h *Home) OK(ip netip.Addr) error {
	if h == nil {
		return nil
	}
	for _, g := range h.guards {
		if !g.net.Contains(ip.Unmap()) {
			continue
		}
		s, err := g.router.check()
		if err != nil {
			return err
		}
		if ip == s.local {
			continue
		}
		if from, err := g.router.w.via(ip); err != nil || from != s.local { // a VPN leads somewhere else
			return ErrAway
		}
	}
	return nil
}

// Here are the networks that may be contacted now.
func (h *Home) Here(allow Allow) Allow {
	out := Allow{}
	for _, p := range allow {
		ok := true
		if h != nil {
			for _, g := range h.guards {
				if g.net == p {
					_, err := g.router.check()
					ok = ok && err == nil
				}
			}
		}
		if ok {
			out = append(out, p)
		}
	}
	return out
}

// Away says whether there is no network to contact, so that nothing seen here is about them.
func (h *Home) Away(allow Allow) bool { return h.Guarded() && len(h.Here(allow)) == 0 }

// While ends the context soon after ip may no longer be contacted.
func (h *Home) While(ctx context.Context, ip netip.Addr) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	if h.Guarded() {
		go func() {
			tick := time.NewTicker(homeWatch)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
					if err := h.OK(ip); err != nil {
						cancel(err)
						return
					}
				}
			}
		}()
	}
	return ctx, func() { cancel(context.Canceled) }
}

// findSite looks for the one interface whose own network the router's address is in.
func findSite(router netip.Addr) (site, error) {
	var found []site
	ifs, err := net.Interfaces()
	if err != nil {
		return site{}, err
	}
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 || len(ifi.HardwareAddr) != 6 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err == nil && p.Addr().Is4() && p.Addr() != router && p.Masked().Contains(router) {
				found = append(found, site{ifi, p.Addr(), changes(ifi.Index)})
			}
		}
	}
	if len(found) != 1 {
		return site{}, fmt.Errorf("%d connections lead to it", len(found))
	}
	if from, err := routeFrom(router); err != nil || from != found[0].local {
		return site{}, errors.New("the way to it leads through another connection")
	}
	return found[0], nil
}

// routeFrom asks the system which of this machine's addresses it would use. Nothing is sent.
func routeFrom(ip netip.Addr) (netip.Addr, error) {
	c, err := net.Dial("udp4", netip.AddrPortFrom(ip, 9).String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return netip.Addr{}, errors.New("no address")
	}
	return a.AddrPort().Addr().Unmap(), nil
}
