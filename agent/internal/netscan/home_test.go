package netscan

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const homeMAC = "02:00:00:00:00:01"

// place is a made-up world.
type place struct {
	mu   sync.Mutex
	s    site
	none error // no way to the router
	mac  string
	via  netip.Addr
	now  time.Time
	asks int
	on   func() // called while the router is asked
}

func (p *place) world() world {
	get := func(f func()) { p.mu.Lock(); defer p.mu.Unlock(); f() }
	return world{
		find: func(netip.Addr) (s site, err error) { get(func() { s, err = p.s, p.none }); return },
		ask: func(site, netip.Addr) (mac string, err error) {
			get(func() {
				p.asks++
				if p.on != nil {
					p.on()
				}
				if mac = p.mac; mac == "" {
					err = errors.New("silence")
				}
			})
			return
		},
		via:   func(netip.Addr) (ip netip.Addr, err error) { get(func() { ip = p.via }); return },
		clock: func() (t time.Time) { get(func() { t = p.now }); return },
	}
}

func (p *place) set(f func()) { p.mu.Lock(); defer p.mu.Unlock(); f() }

var me = netip.MustParseAddr("192.168.1.124")

func atHome(t *testing.T) (*place, Allow, *Home) {
	t.Helper()
	p := &place{s: site{ifi: net.Interface{Index: 3, Name: "wlan0", HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 9}}, local: me, changes: "4"},
		mac: homeMAC, via: me, now: time.Now()}
	allow, h, err := parseNetworks([]Network{{"192.168.1.0/24", "192.168.1.1", homeMAC}}, p.world(), true)
	if err != nil {
		t.Fatal(err)
	}
	return p, allow, h
}

func TestOnlyBehindTheRouter(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.7")
	for name, c := range map[string]struct {
		f  func(p *place)
		ok bool
	}{
		"at home":                      {func(*place) {}, true},
		"another router":               {func(p *place) { p.mac = "02:00:00:00:00:02" }, false},
		"no router answers":            {func(p *place) { p.mac = "" }, false},
		"not on that network":          {func(p *place) { p.none = errors.New("no") }, false},
		"a VPN leads there":            {func(p *place) { p.via = netip.MustParseAddr("10.2.0.2") }, false},
		"moved while asking":           {func(p *place) { p.on = func() { p.s.changes = "6" } }, false},
		"left while asking":            {func(p *place) { p.on = func() { p.none = errors.New("gone") } }, false},
		"another address while asking": {func(p *place) { p.on = func() { p.s.local = netip.MustParseAddr("192.168.1.9") } }, false},
	} {
		p, allow, h := atHome(t)
		c.f(p)
		err := h.OK(ip)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrAway)) {
			t.Errorf("%s: %v", name, err)
		}
		// Asked again, a connection that changed once has settled, and a route is about one address.
		if name != "a VPN leads there" && !strings.HasSuffix(name, "while asking") && (len(h.Here(allow)) == 1) != c.ok {
			t.Errorf("%s: here %v", name, h.Here(allow))
		}
	}
}

func TestAnAnswerIsRememberedOnlyWhileNothingChanges(t *testing.T) {
	ip := netip.MustParseAddr("192.168.1.7")
	p, _, h := atHome(t)
	ok := func(asks int, want bool, what string) {
		t.Helper()
		if err := h.OK(ip); (err == nil) != want || p.asks != asks {
			t.Fatalf("%s: %v after %d questions", what, err, p.asks)
		}
	}
	ok(1, true, "first")
	ok(1, true, "right after")
	p.set(func() { p.now = p.now.Add(homeFresh - time.Millisecond) })
	ok(1, true, "still fresh")
	p.set(func() { p.now = p.now.Add(time.Millisecond) })
	ok(2, true, "old")
	p.set(func() { p.s.changes = "6" })
	ok(3, true, "the connection was lost and made")
	p.set(func() { p.mac = "02:00:00:00:00:02" })
	ok(3, true, "not asked yet")
	p.set(func() { p.s.changes = "8" })
	ok(4, false, "another network with the same addresses")
	ok(4, false, "remembered as well")
	p.set(func() { p.mac, p.s.changes = homeMAC, "10" })
	ok(5, true, "home again")
	p.set(func() { p.s.ifi.Index = 9 })
	ok(6, true, "another interface")
	p.set(func() { p.now = p.now.Add(-time.Hour) })
	ok(7, true, "the clock went back")
	p.set(func() { p.s.changes = "" })
	ok(8, true, "unknown whether it changed")
	ok(9, true, "and so never remembered")
}

// A steady clock stands still while a laptop sleeps, so what it says must not be enough.
func TestAnAnswerDoesNotOutliveSleep(t *testing.T) {
	for _, c := range []struct {
		steady, wall time.Duration
		ok           bool
	}{{0, 0, true}, {time.Second, time.Second, true}, {time.Second, 8 * time.Hour, false}, {8 * time.Hour, time.Second, false},
		{time.Second, -time.Hour, false}, {-time.Second, time.Second, false}, {homeFresh, 0, false}, {0, homeFresh, false}} {
		if fresh(c.steady, c.wall) != c.ok {
			t.Error(c)
		}
	}
	at := time.Now()
	if (&router{}).fresh(at) || !(&router{at: at}).fresh(at.Add(time.Second)) {
		t.Error("the router's own")
	}
	// Both clocks are really asked: without the steady one's reading, the other decides.
	if (&router{at: at}).fresh(at.Round(0).Add(time.Hour)) {
		t.Error("the wall clock")
	}
}

func TestNetworksInTheConfig(t *testing.T) {
	var got []Network
	if err := json.Unmarshal([]byte(`["10.0.0.0/24", {"network":"192.168.1.0/24","router":"192.168.1.1","mac":"AA-BB-CC-DD-EE-F0"}]`), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != (Network{CIDR: "10.0.0.0/24"}) || got[1] != (Network{"192.168.1.0/24", "192.168.1.1", "AA-BB-CC-DD-EE-F0"}) {
		t.Fatalf("%+v", got)
	}
	for _, bad := range []string{`[null]`, `[1]`, `[{}]`, `[[]]`, `[true]`,
		`[{"network":"192.168.1.0/24"}]`, `[{"network":"192.168.1.0/24","router":"192.168.1.1"}]`,
		`[{"network":"192.168.1.0/24","mac":"aa:bb:cc:dd:ee:f0"}]`,
		`[{"network":"192.168.1.0/24","ruoter":"192.168.1.1","mac":"aa:bb:cc:dd:ee:f0"}]`,
		`[{"network":"192.168.1.0/24","router":"192.168.1.1","mac":"aa:bb:cc:dd:ee:f0","x":1}]`} {
		if err := json.Unmarshal([]byte(bad), &got); err == nil {
			t.Errorf("%s: accepted as %+v", bad, got)
		}
	}
	// An agent from before this must not take the entry for a network it may scan anywhere.
	var old []string
	if json.Unmarshal([]byte(`[{"network":"192.168.1.0/24","router":"192.168.1.1","mac":"aa:bb:cc:dd:ee:f0"}]`), &old) == nil {
		t.Error("an old agent would read it")
	}
	g := func(n, r, m string) Network { return Network{n, r, m} }
	good := g("192.168.1.0/24", "192.168.1.1", homeMAC)
	for _, bad := range [][]Network{
		{g("192.168.1.0/24", "192.168.1.1", "")}, {g("192.168.1.0/24", "", homeMAC)}, {g("192.168.1.0/24", "8.8.8.8", homeMAC)},
		{g("192.168.1.0/24", "router.lan", homeMAC)}, {g("192.168.1.0/24", "fd00::1", homeMAC)},
		{g("192.168.1.0/24", "192.168.1.1", "ff:ff:ff:ff:ff:ff")}, {g("192.168.1.0/24", "192.168.1.1", "00:00:00:00:00:00")},
		{g("192.168.1.0/24", "192.168.1.1", "02:00:00:00:00:01:02:03")},
		{g("8.8.8.0/24", "192.168.1.1", homeMAC)}, {g("192.168.0.0/16", "192.168.1.1", homeMAC)},
		{good, {CIDR: "192.168.1.0/24"}}, {{CIDR: "192.168.0.0/20"}, good}, {good, {CIDR: "192.168.1.128/25"}}, {good, good},
	} {
		if _, _, err := parseNetworks(bad, world{}, true); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, _, err := parseNetworks([]Network{good}, world{}, false); err == nil || !strings.Contains(err.Error(), "only be checked on Linux") {
		t.Errorf("where it cannot be checked: %v", err)
	}
	if _, h, err := parseNetworks(Plain("192.168.1.0/24", "192.168.1.128/25"), world{}, false); err != nil || h.Guarded() {
		t.Errorf("without routers: %v", err)
	}
	// Two networks behind one router share what is found out about it.
	if _, h, err := parseNetworks([]Network{good, g("10.0.0.0/24", "192.168.1.1", "02-00-00-00-00-01")}, world{}, true); err != nil ||
		h.guards[0].router != h.guards[1].router {
		t.Errorf("two networks: %v", err)
	}
}

func TestANetworkWithoutARouterIsNotHeldBack(t *testing.T) {
	p, _, _ := atHome(t)
	p.mac = "02:00:00:00:00:02"
	allow, h, err := parseNetworks([]Network{{"192.168.1.0/24", "192.168.1.1", homeMAC}, {CIDR: "10.0.0.0/24"}}, p.world(), true)
	if err != nil {
		t.Fatal(err)
	}
	if h.OK(netip.MustParseAddr("10.0.0.5")) != nil || h.OK(netip.MustParseAddr("192.168.1.5")) == nil || h.Away(allow) {
		t.Error("wrong")
	}
	if got := h.Here(allow).Strings(); len(got) != 1 || got[0] != "10.0.0.0/24" {
		t.Errorf("here %v", got)
	}
	if h.OK(netip.MustParseAddr("::ffff:192.168.1.5")) == nil {
		t.Error("the same address written differently")
	}
	var none *Home
	if none.OK(me) != nil || none.Guarded() || none.Away(allow) || none.Away(nil) || len(none.Here(allow)) != 2 {
		t.Error("without routers everything is as before")
	}
}

// Nothing is sent when away: these return at once, and would otherwise wait for answers for many seconds.
func TestNothingIsContactedWhenAway(t *testing.T) {
	p, allow, h := atHome(t)
	p.mac = "02:00:00:00:00:02"
	ctx, start := context.Background(), time.Now()
	if _, err := Scan(ctx, allow, h, "192.168.1.0/24", nil, nil); !errors.Is(err, ErrAway) {
		t.Errorf("scan: %v", err)
	}
	if up, _, err := Check(ctx, allow, h, "192.168.1.7", 0); up || !errors.Is(err, ErrAway) {
		t.Errorf("check: %v", err)
	}
	for _, tool := range []string{"ping", "port", "dns"} {
		for _, target := range []string{"192.168.1.7", "example.invalid"} {
			if _, err := Tool(ctx, allow, h, tool, target, []int{80}); !errors.Is(err, ErrAway) {
				t.Errorf("%s %s: %v", tool, target, err)
			}
		}
	}
	if took := time.Since(start); took > 300*time.Millisecond {
		t.Errorf("took %v", took)
	}
}

func TestLeavingDuringAScanEndsItWithoutResults(t *testing.T) {
	// The network is this machine's own loopback here, so that nothing real is looked at.
	p, _, _ := atHome(t)
	allow := Allow{netip.MustParsePrefix("127.0.0.0/24")}
	h := &Home{guards: []guard{{allow[0], &router{w: p.world(), addr: netip.MustParseAddr("192.168.1.1"), mac: homeMAC}}}}
	n := 0
	w := p.world()
	h.guards[0].router.w.via = func(ip netip.Addr) (netip.Addr, error) {
		p.mu.Lock()
		if n++; n == 100 {
			p.s.changes, p.mac = "6", "02:00:00:00:00:02"
		}
		p.mu.Unlock()
		return w.via(ip)
	}
	start := time.Now()
	hosts, err := Scan(context.Background(), allow, h, "127.0.0.0/24", []int{1}, nil)
	if hosts != nil || !errors.Is(err, ErrAway) || time.Since(start) > arpSettle {
		t.Errorf("%d hosts, %v after %v", len(hosts), err, time.Since(start))
	}
}

func TestLeavingDuringACheckGivesNoAnswer(t *testing.T) {
	p, _, _ := atHome(t)
	allow := Allow{netip.MustParsePrefix("127.0.0.0/24")}
	h := &Home{guards: []guard{{allow[0], &router{w: p.world(), addr: netip.MustParseAddr("192.168.1.1"), mac: homeMAC}}}}
	n := 0
	w := p.world()
	h.guards[0].router.w.via = func(ip netip.Addr) (netip.Addr, error) {
		p.set(func() {
			if n++; n == 1 { // allowed, and gone by the time the port was tried
				p.s.changes, p.mac = "6", "02:00:00:00:00:02"
			}
		})
		return w.via(ip)
	}
	if up, took, err := Check(context.Background(), allow, h, "127.0.0.1", 1); up || took != 0 || !errors.Is(err, ErrAway) || n != 1 {
		t.Errorf("%v after %d", err, n)
	}
}

func TestWhileEndsWhenAway(t *testing.T) {
	p, _, h := atHome(t)
	ctx, stop := h.While(context.Background(), netip.MustParseAddr("192.168.1.7"))
	defer stop()
	p.set(func() { p.mac, p.s.changes = "", "5" })
	select {
	case <-ctx.Done():
		if !errors.Is(context.Cause(ctx), ErrAway) {
			t.Error(context.Cause(ctx))
		}
	case <-time.After(3 * homeWatch):
		t.Fatal("still going")
	}
}

func TestARPAnswers(t *testing.T) {
	mine, his := net.HardwareAddr{2, 0, 0, 0, 0, 9}, net.HardwareAddr{2, 0, 0, 0, 0, 1}
	r := netip.MustParseAddr("192.168.1.1")
	q := arpRequest(mine, me, r)
	if len(q) != arpLen || q[7] != 1 || string(q[8:14]) != string(mine) || string(q[24:28]) != string(r.AsSlice()) {
		t.Fatalf("% x", q)
	}
	good := func() []byte {
		b := arpRequest(his, r, me) // sender and target the other way around
		b[7] = 2
		copy(b[18:24], mine)
		return b
	}
	if got := arpAnswer(append(good(), make([]byte, 18)...), append(his, 0, 0), mine, me, r); got != his.String() {
		t.Fatalf("%q", got)
	}
	for name, f := range map[string]func(b []byte) []byte{
		"a question":                  func(b []byte) []byte { b[7] = 1; return b },
		"about another address":       func(b []byte) []byte { b[17] = 2; return b },
		"to another machine":          func(b []byte) []byte { b[27] = 1; return b },
		"to another hardware address": func(b []byte) []byte { b[23] = 1; return b },
		"short":                       func(b []byte) []byte { return b[:27] },
		"not IPv4":                    func(b []byte) []byte { b[2] = 0x86; return b },
		"not Ethernet":                func(b []byte) []byte { b[1] = 6; return b },
		"long addresses":              func(b []byte) []byte { b[4] = 8; return b },
		"long protocol addresses":     func(b []byte) []byte { b[5] = 16; return b },
		"from somebody else":          func(b []byte) []byte { b[13] = 7; return b },
		"empty":                       func([]byte) []byte { return nil },
	} {
		if got := arpAnswer(f(good()), his, mine, me, r); got != "" {
			t.Errorf("%s: %s", name, got)
		}
	}
	if arpAnswer(good(), nil, mine, me, r) != "" {
		t.Error("without a sender")
	}
}
