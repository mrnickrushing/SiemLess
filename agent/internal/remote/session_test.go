//go:build linux

package remote

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

func key(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// tap is what the server sees.
type tap struct {
	net.Conn
	mu  sync.Mutex
	all bytes.Buffer
}

func (c *tap) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.all.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func pair(t *testing.T) (*tap, *tap) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ch := make(chan net.Conn)
	go func() { c, _ := l.Accept(); ch <- c }()
	a, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-ch
	t.Cleanup(func() { a.Close(); b.Close() })
	return &tap{Conn: a}, &tap{Conn: b}
}

type world struct {
	agent, laptop ed25519.PrivateKey
	cfg           Config
	home          *netscan.Home
	a, b          *tap
	out           chan Outcome
	began         chan Outcome
	ctx           context.Context
	cancel        context.CancelFunc
}

func newWorld(t *testing.T, tunnels ...string) *world {
	me, _ := user.Current()
	w := &world{agent: key(t), laptop: key(t), out: make(chan Outcome, 1), began: make(chan Outcome, 1)}
	s, _ := NewSecret()
	w.cfg = Config{Approvers: []Approver{{Name: "phone", Secret: s}, {Name: "laptop", Key: Public(w.laptop)}},
		Terminal: &Terminal{User: me.Username}, Tunnels: tunnels}
	w.a, w.b = pair(t)
	w.ctx, w.cancel = context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(w.cancel)
	return w
}

func (w *world) serve() {
	allow, _ := netscan.ParseAllow([]string{"192.168.1.0/24"})
	go func() { w.out <- Serve(w.ctx, w.b, w.agent, w.cfg, allow, w.home, func(o Outcome) { w.began <- o }) }()
}

func (w *world) start(h Hello) (*Session, error) {
	return Start(w.ctx, w.a, w.laptop, Public(w.agent), h)
}

func outcome(t *testing.T, w *world) Outcome {
	t.Helper()
	select {
	case o := <-w.out:
		return o
	case <-time.After(20 * time.Second):
		t.Fatal("the session did not end")
		return Outcome{}
	}
}

func TestOnlyTheRightKeys(t *testing.T) {
	for name, f := range map[string]func(*world) (*Session, error){
		"unknown laptop": func(w *world) (*Session, error) {
			return Start(w.ctx, w.a, key(t), Public(w.agent), Hello{Kind: "terminal"})
		},
		"other agent": func(w *world) (*Session, error) {
			return Start(w.ctx, w.a, w.laptop, Public(key(t)), Hello{Kind: "terminal"})
		},
		"no key": func(w *world) (*Session, error) { return Start(w.ctx, w.a, w.laptop, "", Hello{Kind: "terminal"}) },
	} {
		w := newWorld(t)
		w.serve()
		s, err := f(w)
		if err == nil {
			s.Close()
			t.Error(name, "got in")
		}
		w.a.Close()
		o := outcome(t, w)
		if o.Approver != "" || len(w.began) != 0 {
			t.Error(name, "began", o)
		}
	}
}

func TestAPhoneSecretOpensNoSession(t *testing.T) {
	w := newWorld(t)
	w.cfg.Approvers = w.cfg.Approvers[:1]
	w.serve()
	if _, err := w.start(Hello{Kind: "terminal"}); err == nil {
		t.Fatal("got in")
	}
	w.a.Close()
	outcome(t, w)
}

// The server sits in the middle. It can only forge a session if it has one of the keys.
func TestServerInTheMiddle(t *testing.T) {
	w := newWorld(t)
	w.serve()
	mid, far := pair(t)
	evil := key(t)
	go func() { // towards the laptop it plays the agent
		_, _, _ = Accept(w.ctx, mid, evil, Config{Approvers: w.cfg.Approvers})
		mid.Close()
	}()
	if _, err := Start(w.ctx, far, w.laptop, Public(w.agent), Hello{Kind: "terminal"}); err == nil {
		t.Fatal("the laptop believed the server")
	}
	if _, err := Start(w.ctx, w.a, evil, Public(w.agent), Hello{Kind: "terminal"}); err == nil {
		t.Fatal("the agent believed the server")
	}
}

func TestOneFlippedBitEndsIt(t *testing.T) {
	w := newWorld(t)
	a2, b2 := pair(t) // laptop -> a2 | b2 -> w.a -> agent, with the server in between
	w.serve()
	n := 0
	go func() {
		buf := make([]byte, 4096)
		for {
			k, err := b2.Read(buf)
			if err != nil {
				return
			}
			if n += k; n > 1500 {
				buf[k-1] ^= 1
			}
			_, _ = w.a.Write(buf[:k])
		}
	}()
	go func() { _, _ = io.Copy(b2, w.a) }()
	s, err := Start(w.ctx, a2, w.laptop, Public(w.agent), Hello{Kind: "terminal"})
	if err == nil {
		defer s.Close()
		for range 50 {
			_ = s.w.send(frameData, 0, []byte("echo hello\n"))
			time.Sleep(5 * time.Millisecond)
		}
	}
	if o := outcome(t, w); o.Err == nil {
		t.Fatal("not noticed")
	}
}

func TestOnlyWhatIsListedInASession(t *testing.T) {
	for _, h := range []Hello{{Kind: "tunnel", Target: "192.168.1.1:22"}, {Kind: "tunnel", Target: "127.0.0.1:22"}, {Kind: "tunnel"},
		{Kind: "tunnel", Target: "192.168.1.1:443 "}, {Kind: "x"}, {}} {
		w := newWorld(t, "192.168.1.1:443")
		w.serve()
		if s, err := w.start(h); err == nil {
			s.Close()
			t.Error("allowed", h)
		} else if !strings.Contains(err.Error(), "this agent") {
			t.Error(h, err)
		}
		if o := outcome(t, w); o.Err == nil || len(w.began) != 0 {
			t.Error(h, o)
		}
	}
	w := newWorld(t)
	w.cfg.Terminal = nil
	w.serve()
	if _, err := w.start(Hello{Kind: "terminal"}); err == nil {
		t.Error("a terminal that is not in the config")
	}
	outcome(t, w)
	w = newWorld(t)
	w.cfg.Terminal.User = "no-such-user-here"
	w.serve()
	if _, err := w.start(Hello{Kind: "terminal"}); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Error(err)
	}
	outcome(t, w)
	// The config is checked once more when it is used.
	w = newWorld(t, "8.8.8.8:53")
	w.serve()
	if _, err := w.start(Hello{Kind: "tunnel", Target: "8.8.8.8:53"}); err == nil {
		t.Error("a target outside the networks")
	}
	outcome(t, w)
}

func TestTerminal(t *testing.T) {
	t.Setenv("SIEMLESS_LEAK", "leaked")
	w := newWorld(t)
	w.serve()
	s, err := w.start(Hello{Kind: "terminal", Cols: 101, Rows: 37})
	if err != nil {
		t.Fatal(err)
	}
	if o := <-w.began; o.Approver != "laptop" || o.Kind != "terminal" || o.Target != w.cfg.Terminal.User {
		t.Fatal(o)
	}
	mark := filepath.Join(t.TempDir(), "pid")
	in, feed := io.Pipe()
	var out bytes.Buffer
	go func() {
		_, _ = io.WriteString(feed, "stty size; tty; echo size-$((40+2)) [$SIEMLESS_LEAK]; (sleep 300 & echo $! > "+mark+"); exit 7\n")
	}()
	code, err := s.Terminal(in, &out)
	if err != nil || code != 7 {
		t.Fatal(code, err, out.String())
	}
	for _, want := range []string{"37 101", "/dev/pts/", "size-42 []"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in %q", want, out.String())
		}
	}
	s.Close()
	if o := outcome(t, w); o.Err != nil {
		t.Fatal(o)
	}
	b, _ := os.ReadFile(mark)
	gone(t, strings.TrimSpace(string(b)))
	for _, c := range []*tap{w.a, w.b} {
		if x := c.all.String(); strings.Contains(x, "size-") || strings.Contains(x, "stty") || strings.Contains(x, "terminal") {
			t.Error("readable on the way")
		}
	}
}

func gone(t *testing.T, pid string) {
	t.Helper()
	if pid == "" {
		t.Fatal("no pid")
	}
	for range 60 {
		s, err := os.ReadFile("/proc/" + pid + "/stat")
		if err != nil || strings.Contains(string(s), ") Z ") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("still running")
}

func TestHangingUpEndsTheShell(t *testing.T) {
	for _, how := range []string{"laptop", "relay", "agent"} {
		w := newWorld(t)
		w.serve()
		s, err := w.start(Hello{Kind: "terminal"})
		if err != nil {
			t.Fatal(err)
		}
		mark := filepath.Join(t.TempDir(), "pid")
		in, feed := io.Pipe()
		go s.Terminal(in, io.Discard)
		_, _ = io.WriteString(feed, "trap '' HUP; sleep 300 & echo $! > "+mark+".t; mv "+mark+".t "+mark+"; cat\n")
		var b []byte
		for i := 0; i < 200 && len(b) == 0; i++ {
			time.Sleep(50 * time.Millisecond)
			b, _ = os.ReadFile(mark)
		}
		switch how {
		case "laptop":
			s.Close()
		case "relay":
			w.b.Conn.Close()
		case "agent":
			w.cancel()
		}
		outcome(t, w)
		gone(t, strings.TrimSpace(string(b)))
	}
}

func TestTunnel(t *testing.T) {
	// The device: answers with the hash of what it was sent, once the sender says that this was all.
	dev, _ := net.Listen("tcp", "127.0.0.1:0")
	defer dev.Close()
	go func() {
		for {
			c, err := dev.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				h := sha256.New()
				n, _ := io.Copy(h, c)
				_, _ = c.Write(h.Sum(nil))
				_, _ = io.CopyN(c, zero{}, n)
			}()
		}
	}()
	w := newWorld(t, dev.Addr().String())
	w.serve()
	s, err := w.start(Hello{Kind: "tunnel", Target: dev.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if o := <-w.began; o.Kind != "tunnel" || o.Target != dev.Addr().String() {
		t.Fatal(o)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go s.Tunnel(l)
	stuck, _ := net.Dial("tcp", l.Addr().String()) // never reads, and must not hold up the others
	defer stuck.Close()
	go io.CopyN(stuck, zero{}, 8<<20)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(40 * time.Second))
			size := []int{0, 1, maxFrame, window, window + 1, 3 << 20}[i%6]
			b := make([]byte, size)
			_, _ = rand.Read(b)
			go func() { _, _ = c.Write(b); _ = c.(*net.TCPConn).CloseWrite() }()
			got, err := io.ReadAll(c)
			want := sha256.Sum256(b)
			if err != nil || len(got) != 32+size || !bytes.Equal(got[:32], want[:]) {
				t.Error(size, len(got), err)
			}
		}()
	}
	wg.Wait()
	s.Close()
	if o := outcome(t, w); o.Err != nil {
		t.Fatal(o.Err)
	}
}

type zero struct{}

func (zero) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestATargetThatIsDown(t *testing.T) {
	x, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := x.Addr().String()
	x.Close()
	w := newWorld(t, addr)
	w.serve()
	s, err := w.start(Hello{Kind: "tunnel", Target: addr})
	if err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go s.Tunnel(l)
	for range maxStreams + 10 { // failed ones must not use up the places
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatal(n, err)
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("left hanging")
		}
		c.Close()
	}
	s.Close()
	outcome(t, w)
}

func TestBadFramesEndTheSession(t *testing.T) {
	dev, _ := net.Listen("tcp", "127.0.0.1:0")
	defer dev.Close()
	big := make([]byte, maxFrame)
	for name, f := range map[string]func(*wire){
		"kind": func(w *wire) { _ = w.send('?', 0, nil) }, "credit": func(w *wire) { _ = w.send(frameOpen, 1, nil); _ = w.send(frameCredit, 1, u32(1)) },
		"short": func(w *wire) { _ = w.send(frameCredit, 1, []byte{1}) }, "again": func(w *wire) { _ = w.send(frameOpen, 1, nil); _ = w.send(frameOpen, 1, nil) },
		"huge": func(w *wire) { _, _ = w.w.Write([]byte{'D', 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff}) },
		"more than fits": func(w *wire) {
			_ = w.send(frameOpen, 1, nil)
			for range 4000 {
				if w.send(frameData, 1, big) != nil {
					return
				}
			}
		},
	} {
		w := newWorld(t, dev.Addr().String())
		w.serve()
		s, err := w.start(Hello{Kind: "tunnel", Target: dev.Addr().String()})
		if err != nil {
			t.Fatal(err)
		}
		f(s.w)
		if o := outcome(t, w); o.Err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestIdle(t *testing.T) {
	over := make(chan struct{})
	i := newIdle(80*time.Millisecond, func() { close(over) })
	for range 5 {
		time.Sleep(30 * time.Millisecond)
		i.touch()
	}
	select {
	case <-over:
		t.Fatal("ended while in use")
	default:
	}
	<-over
	i.touch()
	if !i.over.Load() {
		t.Fatal("came back")
	}
}

func TestLoadKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d", "remote.key")
	a, err := LoadKey(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadKey(p)
	if err != nil || !a.Equal(b) {
		t.Fatal(err)
	}
	if i, _ := os.Stat(p); i.Mode().Perm() != 0o600 {
		t.Fatal(i.Mode())
	}
	_ = os.Chmod(p, 0o640)
	if _, err := LoadKey(p); err == nil {
		t.Fatal("a key that others can read was used")
	}
	_ = os.WriteFile(p, []byte("x"), 0o600)
	_ = os.Chmod(p, 0o600)
	if _, err := LoadKey(p); err == nil {
		t.Fatal("damaged")
	}
}

func TestABrokenConnectionIsBrokenOnBothSides(t *testing.T) {
	dev, _ := net.Listen("tcp", "127.0.0.1:0")
	defer dev.Close()
	go func() {
		for {
			c, err := dev.Accept()
			if err != nil {
				return
			}
			_, _ = io.ReadFull(c, make([]byte, 10))
			_ = c.(*net.TCPConn).SetLinger(0) // reset, with an upload going on
			c.Close()
		}
	}()
	w := newWorld(t, dev.Addr().String())
	w.serve()
	s, err := w.start(Hello{Kind: "tunnel", Target: dev.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	<-w.began
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go s.Tunnel(l)
	for range 2 * maxStreams { // none of them may stay behind, either
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		_, err = io.Copy(c, io.LimitReader(zero{}, 64<<20))
		var ne net.Error
		if err == nil || errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("the upload hangs: ", err)
		}
		c.Close()
	}
}

func TestATunnelNeedsThisMachineToBeHome(t *testing.T) {
	_, home, err := netscan.ParseNetworks([]netscan.Network{{CIDR: "10.255.254.0/24", Router: "10.255.254.1", MAC: "02:00:00:00:00:01"}})
	if !netscan.CanCheckRouter {
		if err == nil {
			t.Fatal("accepted where it cannot be checked")
		}
		return
	}
	w := newWorld(t, "10.255.254.7:443")
	w.home = home
	allow, _ := netscan.ParseAllow([]string{"10.255.254.0/24"})
	go func() { w.out <- Serve(w.ctx, w.b, w.agent, w.cfg, allow, w.home, func(o Outcome) { w.began <- o }) }()
	if s, err := w.start(Hello{Kind: "tunnel", Target: "10.255.254.7:443"}); err == nil {
		s.Close()
		t.Error("opened")
	} else if !strings.Contains(err.Error(), "not behind the router") {
		t.Error(err)
	}
	if o := outcome(t, w); !errors.Is(o.Err, netscan.ErrAway) || len(w.began) != 0 {
		t.Error(o.Err)
	}
}

func TestATunnelSendsNothingOnceItMayNot(t *testing.T) {
	a, b := pair(t)
	var gone error
	g := &guarded{a.Conn, func() error { return gone }}
	if _, err := g.Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	gone = netscan.ErrAway
	if n, err := g.Write([]byte("two")); n != 0 || !errors.Is(err, netscan.ErrAway) {
		t.Error(n, err)
	}
	g.Close()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(b.Conn)
	if strings.Contains(string(got), "two") || err == nil {
		t.Errorf("%q, %v: the connection should have been dropped", got, err)
	}
	a, b = pair(t)
	gone = nil
	g = &guarded{a.Conn, func() error { return gone }}
	_, _ = g.Write([]byte("all"))
	if err := g.CloseWrite(); err != nil {
		t.Error(err)
	}
	if got, err := io.ReadAll(b.Conn); string(got) != "all" || err != nil {
		t.Errorf("%q %v", got, err)
	}
	g.Close()
	a, b = pair(t) // closed without another word
	g = &guarded{a.Conn, func() error { return netscan.ErrAway }}
	g.Close()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(b.Conn); err == nil {
		t.Error("ended politely")
	}
}
