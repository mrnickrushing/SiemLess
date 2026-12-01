package netscan

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	workers     = 64
	connTimeout = 700 * time.Millisecond
	// After this long, the kernel has given up on addresses nobody answered for, even ones it remembered.
	arpSettle = 9 * time.Second
	MaxPorts  = 200
)

// Ports that some device on almost any network answers or refuses.
var knock = []int{80, 443, 22, 445}

// DefaultPorts are looked at when a scan names none.
var DefaultPorts = []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 515, 548, 554, 587, 631, 636, 993,
	1433, 1723, 1883, 2049, 2375, 3000, 3128, 3306, 3389, 5000, 5060, 5432, 5900, 5985, 6379, 7547, 8000, 8006, 8080, 8081, 8123,
	8443, 8883, 8888, 9000, 9090, 9100, 9200, 10000, 11211, 27017, 32400}

// Host is a device that answered.
type Host struct {
	IP        string  `json:"ip"`
	MAC       string  `json:"mac,omitempty"`
	Hostname  string  `json:"hostname,omitempty"`
	LatencyMS float64 `json:"latency_ms,omitempty"`
	Ports     []int   `json:"ports"`
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// each runs f for every item, a bounded number at a time.
func each[T any](ctx context.Context, items []T, f func(T)) { eachOf(ctx, workers, items, f) }

func eachOf[T any](ctx context.Context, n int, items []T, f func(T)) {
	sem, wg := make(chan struct{}, n), sync.WaitGroup{}
	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			f(it)
		}()
	}
	wg.Wait()
}

// Scan finds the devices of one allowed network and the ports they answer on. progress is told how many addresses
// have been tried.
func Scan(ctx context.Context, allow Allow, home *Home, cidr string, ports []int, progress func(done, total int)) ([]Host, error) {
	p, err := allow.Network(cidr)
	if err != nil {
		return nil, err
	}
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	if ports, err = cleanPorts(ports, MaxPorts); err != nil {
		return nil, err
	}
	ips := Hosts(p)
	if err := home.OK(p.Addr()); err != nil {
		return nil, err
	}
	ctx, stop := home.While(ctx, p.Addr())
	defer stop()
	// What was found before and after this machine moved would be about two networks, so one refusal ends the scan.
	ctx, fail := context.WithCancelCause(ctx)
	defer fail(nil)
	at := func(ip netip.Addr) bool {
		if err := home.OK(ip); err != nil {
			fail(err)
		}
		return ctx.Err() == nil
	}
	var mu sync.Mutex
	found, done, start := map[netip.Addr]*Host{}, 0, time.Now()
	each(ctx, ips, func(ip netip.Addr) {
		if !at(ip) {
			return
		}
		poke(ip)
		took, up, _ := ping(ctx, ip, connTimeout)
		for i := 0; i < len(knock) && !up && at(ip); i++ {
			_, up, took = connect(ctx, ip, knock[i], connTimeout)
		}
		mu.Lock()
		defer mu.Unlock()
		if up {
			found[ip] = &Host{IP: ip.String(), LatencyMS: ms(took), Ports: []int{}}
		}
		if done++; done%256 == 0 && progress != nil {
			progress(done, len(ips))
		}
	})
	if wait := arpSettle - time.Since(start); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
	}
	macs := neighbours(ctx)
	for _, ip := range ips {
		if mac := macs[ip.String()]; mac != "" {
			if found[ip] == nil {
				found[ip] = &Host{IP: ip.String(), Ports: []int{}}
			}
			found[ip].MAC = mac
		}
	}
	type try struct {
		h    *Host
		ip   netip.Addr
		port int
	}
	var tries []try
	var out []*Host
	for _, ip := range ips { // in address order
		if h := found[ip]; h != nil {
			out = append(out, h)
			for _, port := range ports {
				tries = append(tries, try{h, ip, port})
			}
		}
	}
	each(ctx, tries, func(t try) {
		if !at(t.ip) {
			return
		}
		if open, _, _ := connect(ctx, t.ip, t.port, connTimeout); open {
			mu.Lock()
			t.h.Ports = append(t.h.Ports, t.port)
			mu.Unlock()
		}
	})
	each(ctx, out, func(h *Host) {
		if at(netip.MustParseAddr(h.IP)) {
			h.Hostname = reverse(ctx, h.IP)
		}
	})
	if !at(p.Addr()) {
		return nil, fmt.Errorf("the scan was stopped: %w", context.Cause(ctx))
	}
	hosts := make([]Host, 0, len(out))
	for _, h := range out {
		sort.Ints(h.Ports)
		hosts = append(hosts, *h)
	}
	return hosts, nil
}

func cleanPorts(ports []int, limit int) ([]int, error) {
	seen, out := map[int]bool{}, []int{}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("%d is not a port", p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 || len(out) > limit {
		return nil, fmt.Errorf("between 1 and %d ports", limit)
	}
	return out, nil
}

func reverse(ctx context.Context, ip string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names, _ := net.DefaultResolver.LookupAddr(ctx, ip)
	if len(names) == 0 {
		return ""
	}
	name := strings.TrimSuffix(names[0], ".")
	if len(name) > 253 {
		name = name[:253]
	}
	return name
}

// Check says whether a watched device is up.
func Check(ctx context.Context, allow Allow, home *Home, target string, port int) (up bool, latencyMS float64, err error) {
	ip, err := allow.Address(target)
	if err != nil {
		return false, 0, err
	}
	if err := home.OK(ip); err != nil {
		return false, 0, err
	}
	ctx, stop := home.While(ctx, ip)
	defer stop()
	up, latencyMS, err = check(ctx, home, ip, port)
	if err == nil {
		err = home.OK(ip) // moved meanwhile: the answer, or that there was none, is about another device
	}
	if err != nil {
		return false, 0, err
	}
	return up, latencyMS, nil
}

func check(ctx context.Context, home *Home, ip netip.Addr, port int) (up bool, latencyMS float64, err error) {
	if port > 0 { // a service: only that port counts
		open, _, took := connect(ctx, ip, port, 3*time.Second)
		return open, ms(took), nil
	}
	for i := 0; i < 2; i++ {
		if err := home.OK(ip); err != nil {
			return false, 0, err
		}
		if took, ok, perr := ping(ctx, ip, 1500*time.Millisecond); ok {
			return true, ms(took), nil
		} else if perr != nil {
			break
		}
	}
	for _, p := range knock {
		if err := home.OK(ip); err != nil {
			return false, 0, err
		}
		if _, alive, took := connect(ctx, ip, p, 1500*time.Millisecond); alive {
			return true, ms(took), nil
		}
	}
	// A phone or a hardened PC may answer nothing but ARP.
	if err := home.OK(ip); err != nil {
		return false, 0, err
	}
	poke(ip)
	select {
	case <-time.After(arpSettle):
	case <-ctx.Done():
		return false, 0, ctx.Err()
	}
	return neighbours(ctx)[ip.String()] != "", 0, nil
}

// Online says whether any of these public addresses (host:port, from the local config) answers.
func Online(ctx context.Context, targets []string) (bool, float64) {
	for _, t := range targets {
		start := time.Now()
		if c, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", t); err == nil {
			c.Close()
			return true, ms(time.Since(start))
		}
	}
	return false, 0
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9_.])?$`)

// Tool runs one of the manual tools and describes the outcome.
func Tool(ctx context.Context, allow Allow, home *Home, tool, target string, ports []int) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if len(target) > 253 || !hostName.MatchString(target) {
		return nil, fmt.Errorf("that is not an address or a name")
	}
	if home.Away(allow) { // names too: they would be looked up by whoever answers here
		return nil, ErrAway
	}
	res := &net.Resolver{}
	if tool == "dns" {
		if ip, err := netip.ParseAddr(target); err == nil {
			names, err := res.LookupAddr(ctx, ip.String())
			if err != nil {
				return nil, fmt.Errorf("no name was found for %s", target)
			}
			return map[string]any{"names": names[:min(len(names), 20)]}, nil
		}
		ips, err := res.LookupHost(ctx, target)
		if err != nil {
			return nil, fmt.Errorf("no address was found for %s", target)
		}
		return map[string]any{"addresses": ips[:min(len(ips), 20)]}, nil
	}
	ip, err := allow.Address(target)
	if _, perr := netip.ParseAddr(target); perr != nil { // a name: what it resolves to has to be allowed, and is what is used
		ips, lerr := res.LookupNetIP(ctx, "ip4", target)
		if lerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("no address was found for %s", target)
		}
		ip, err = allow.Address(ips[0].Unmap().String())
	}
	if err != nil {
		return nil, err
	}
	if err := home.OK(ip); err != nil {
		return nil, err
	}
	switch tool {
	case "ping":
		times, sent := []float64{}, 4
		for i := 0; i < sent; i++ {
			if err := home.OK(ip); err != nil {
				return nil, err
			}
			took, ok, err := ping(ctx, ip, 2*time.Second)
			if err != nil {
				return nil, err
			}
			if ok {
				times = append(times, ms(took))
			}
		}
		return map[string]any{"address": ip.String(), "sent": sent, "received": len(times), "ms": times}, nil
	case "port":
		ports, err := cleanPorts(ports, 32)
		if err != nil {
			return nil, err
		}
		var mu sync.Mutex
		state := map[string]string{}
		each(ctx, ports, func(p int) {
			if home.OK(ip) != nil {
				return
			}
			open, alive, _ := connect(ctx, ip, p, 3*time.Second)
			s := "no answer"
			if open {
				s = "open"
			} else if alive {
				s = "closed"
			}
			mu.Lock()
			state[fmt.Sprint(p)] = s
			mu.Unlock()
		})
		if err := home.OK(ip); err != nil {
			return nil, err
		}
		return map[string]any{"address": ip.String(), "ports": state}, nil
	}
	return nil, fmt.Errorf("unknown tool %q", tool)
}

// Gateway pings the router this computer itself uses. It is not limited to the listed networks, since a laptop's router is
// wherever the laptop is. The address comes from this computer's own routes, never from the server.
func Gateway(ctx context.Context, ip netip.Addr) (float64, bool) {
	took, ok, _ := ping(ctx, ip, 1500*time.Millisecond)
	return ms(took), ok
}
