package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

// Limits of one session, whoever asked for it and whatever the server says.
const (
	SessionLimit = time.Hour
	IdleLimit    = 10 * time.Minute
	helloTime    = 30 * time.Second
	dialTime     = 10 * time.Second
	pingEvery    = 15 * time.Second
)

// ErrNotAllowed means that somebody who may open sessions asked for something the config does not list.
var ErrNotAllowed = errors.New("this agent's config does not allow")

// Outcome is what is logged and reported about a session. Not what was typed or transferred: only the two ends know.
type Outcome struct {
	Approver string
	Kind     string
	Target   string
	Began    time.Time
	Err      error
}

// Serve is the agent's side of one session. allow is the agent's own list of networks, home where they are, started is called once the
// other side has proven who it is and what it wants is allowed.
func Serve(ctx context.Context, raw net.Conn, key ed25519.PrivateKey, cfg Config, allow netscan.Allow, home *netscan.Home, started func(Outcome)) Outcome {
	o := Outcome{Began: time.Now()}
	ctx, cancel := context.WithTimeout(ctx, SessionLimit)
	defer cancel()
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn, who, err := Accept(ctx, raw, key, cfg)
	if err != nil {
		o.Err = err
		return o
	}
	o.Approver = who
	w := newWire(conn)
	late := time.AfterFunc(helloTime, func() { raw.Close() })
	h, err := w.readHello()
	late.Stop()
	if err != nil {
		o.Err = err
		return o
	}
	o.Kind, o.Target = h.Kind, h.Target
	idle := newIdle(IdleLimit, cancel)
	defer idle.stop()
	refuse := func(err error) Outcome {
		_ = w.hello(Hello{Kind: h.Kind, Error: err.Error()})
		_ = conn.CloseWrite()
		drain(raw)
		o.Err = err
		return o
	}
	begin := func() error {
		if started != nil {
			started(o)
		}
		go pings(ctx, w)
		return w.hello(Hello{Kind: h.Kind, Target: h.Target})
	}
	switch h.Kind {
	case "terminal":
		o.Target = ""
		if cfg.Terminal == nil {
			return refuse(fmt.Errorf("%w a terminal", ErrNotAllowed))
		}
		o.Target = cfg.Terminal.User
		t, err := openTerminal(cfg.Terminal.User, h.Cols, h.Rows)
		if err != nil {
			return refuse(err)
		}
		if o.Err = begin(); o.Err != nil {
			t.close()
			return o
		}
		o.Err = serveTerminal(conn, w, t, idle)
	case "tunnel":
		addr, err := cfg.tunnelTo(h.Target, allow)
		if err != nil {
			return refuse(err)
		}
		ip := netip.MustParseAddrPort(addr).Addr()
		if err := home.OK(ip); err != nil {
			return refuse(err)
		}
		here, leave := home.While(ctx, ip)
		defer leave()
		left := context.AfterFunc(here, func() { raw.Close() })
		defer left()
		if o.Err = begin(); o.Err != nil {
			return o
		}
		m := newMux(w, func() (net.Conn, error) {
			if err := home.OK(ip); err != nil {
				return nil, err
			}
			c, err := net.DialTimeout("tcp", addr, dialTime)
			if err != nil {
				return nil, err
			}
			return &guarded{c, func() error { return home.OK(ip) }}, nil
		}, idle.touch)
		o.Err = m.run()
		if errors.Is(context.Cause(here), netscan.ErrAway) {
			o.Err = netscan.ErrAway
			return o
		}
	default:
		o.Kind, o.Target = "", ""
		return refuse(fmt.Errorf("%w that kind of session", ErrNotAllowed))
	}
	if idle.over.Load() {
		o.Err = errors.New("ended after 10 minutes without use")
	} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		o.Err = errors.New("ended after an hour")
	} else if Ended(o.Err) {
		o.Err = nil
	}
	return o
}

// guarded is a connection that may have to be given up at any time: another device can have the address from then on. What
// was not delivered by then is thrown away rather than repeated.
type guarded struct {
	net.Conn
	may func() error
}

func (g *guarded) Write(b []byte) (int, error) {
	if err := g.may(); err != nil {
		g.drop()
		return 0, err
	}
	return g.Conn.Write(b)
}

func (g *guarded) CloseWrite() error {
	if t, ok := g.Conn.(*net.TCPConn); ok {
		return t.CloseWrite()
	}
	return nil
}

func (g *guarded) Close() error {
	if g.may() != nil {
		g.drop()
	}
	return g.Conn.Close()
}

func (g *guarded) drop() {
	if t, ok := g.Conn.(*net.TCPConn); ok {
		_ = t.SetLinger(0)
	}
}

// tunnelTo is the listed target, taken from the config and checked against the networks once more.
func (c Config) tunnelTo(target string, allow netscan.Allow) (string, error) {
	for _, t := range c.Tunnels {
		if t == target {
			a, err := tunnel(t, allow)
			return a.String(), err
		}
	}
	return "", fmt.Errorf("%w that target", ErrNotAllowed)
}

// drain lets the last words arrive before the connection goes.
func drain(c net.Conn) {
	t := time.AfterFunc(5*time.Second, func() { c.Close() })
	defer t.Stop()
	_, _ = io.Copy(io.Discard, c)
}

func serveTerminal(conn *tls.Conn, w *wire, t *term, idle *idle) error {
	var once sync.Once
	var code int
	end := func() { once.Do(func() { code = t.close() }) }
	output := make(chan struct{})
	read := make(chan struct{})
	go func() {
		defer close(read)
		buf := make([]byte, 16<<10)
		for {
			n, err := t.master.Read(buf)
			if n > 0 && w.send(frameData, 0, buf[:n]) != nil {
				break
			}
			if err != nil {
				break
			}
		}
	}()
	go func() {
		defer close(output)
		select {
		case <-read: // everything that had the terminal open is gone, or so is the other side
		case <-t.exited:
			select {
			case <-read:
			case <-time.After(300 * time.Millisecond): // the last of its output
			}
		}
		end()
		<-read
		_ = w.send(frameExit, 0, u32(uint32(code)))
		_ = conn.CloseWrite()
		time.AfterFunc(helloTime, func() { conn.Close() }) // the other side normally hangs up now
	}()
	err := func() error {
		for {
			f, err := w.next()
			if err != nil {
				return err
			}
			switch f.kind {
			case frameData:
				idle.touch()
				if _, err := t.master.Write(f.data); err != nil {
					continue // the shell is gone: its exit code is on its way
				}
			case frameResize:
				if len(f.data) != 4 {
					return errors.New("bad frame")
				}
				_ = t.resize(binary.BigEndian.Uint16(f.data), binary.BigEndian.Uint16(f.data[2:]))
			case framePing:
			default:
				return errors.New("bad frame")
			}
		}
	}()
	end()
	conn.Close()
	<-output
	return err
}

// pings keep the relay from taking a quiet session for a broken one. They do not count as use.
func pings(ctx context.Context, w *wire) {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if w.send(framePing, 0, nil) != nil {
				return
			}
		}
	}
}

type idle struct {
	d    time.Duration
	t    *time.Timer
	over atomic.Bool
}

func newIdle(d time.Duration, end func()) *idle {
	i := &idle{d: d}
	i.t = time.AfterFunc(d, func() { i.over.Store(true); end() })
	return i
}

func (i *idle) touch() {
	if !i.over.Load() {
		i.t.Reset(i.d)
	}
}
func (i *idle) stop() { i.t.Stop() }

// Session is the approver's side.
type Session struct {
	w    *wire
	conn *tls.Conn
}

// Start proves who this is, checks the agent's key and asks for one thing.
func Start(ctx context.Context, raw net.Conn, key ed25519.PrivateKey, agent string, h Hello) (*Session, error) {
	conn, err := Connect(ctx, raw, key, agent)
	if err != nil {
		return nil, err
	}
	s := &Session{newWire(conn), conn}
	if err := s.w.hello(h); err != nil {
		conn.Close()
		return nil, err
	}
	a, err := s.w.readHello()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("the agent ended the session: %w", err)
	}
	if a.Error != "" {
		conn.Close()
		return nil, errors.New(clean(a.Error))
	}
	go pings(ctx, s.w)
	return s, nil
}

func clean(s string) string {
	t := tailBuffer{max: 500}
	_, _ = t.Write([]byte(s))
	return t.String()
}

func (s *Session) Close() { s.conn.Close() }

func (s *Session) Resize(cols, rows uint16) error {
	return s.w.send(frameResize, 0, binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, cols), rows))
}

// Terminal connects a terminal until the shell there ends, and returns its exit code.
func (s *Session) Terminal(in io.Reader, out io.Writer) (int, error) {
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := in.Read(buf)
			if n > 0 && s.w.send(frameData, 0, buf[:n]) != nil {
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		f, err := s.w.next()
		if err != nil {
			return -1, err
		}
		switch f.kind {
		case frameData:
			if _, err := out.Write(f.data); err != nil {
				return -1, err
			}
		case frameExit:
			if len(f.data) != 4 {
				return -1, errors.New("bad frame")
			}
			return int(int32(binary.BigEndian.Uint32(f.data))), nil
		case framePing:
		default:
			return -1, errors.New("bad frame")
		}
	}
}

// Tunnel hands connections to a port of this computer on to the agent's target, until the session ends.
func (s *Session) Tunnel(l net.Listener) error {
	m := newMux(s.w, nil, func() {})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = m.carry(c)
		}
	}()
	defer l.Close()
	return m.run()
}
