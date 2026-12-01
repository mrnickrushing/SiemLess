package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	relayChunk = 64 << 10
	relayWait  = 45 * time.Second // the server answers within 20
	relayTries = 6
	relayPause = 200 * time.Millisecond // a server that answers at once cannot keep the agent busy
)

// relayConn is a connection through the server, made of ordinary requests: they get through proxies and firewalls
// that let the agent report. Bytes are counted on both sides, so one that has to be repeated after an error is
// neither lost nor doubled. That only matters for working, not for safety: TLS inside notices any change.
type relayConn struct {
	ctx    context.Context
	cancel context.CancelFunc
	http   *http.Client
	base   string
	token  string

	wmu  sync.Mutex
	sent int64
	rmu  sync.Mutex
	got  int64
	left []byte

	rlimit, wlimit limit
	close          sync.Once
}

// Relay connects to one end of a session at the server.
func Relay(ctx context.Context, h *http.Client, base, token string) net.Conn {
	ctx, cancel := context.WithCancel(ctx)
	c := *h
	c.Timeout = 0
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &relayConn{ctx: ctx, cancel: cancel, http: &c, base: base, token: token}
}

var errEnded = errors.New("ended")

func (c *relayConn) request(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, relayWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "siemless-agent")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, relayChunk+1))
	if err == nil && len(b) > relayChunk {
		err = errors.New("the server's answer is too long")
	}
	return b, resp.StatusCode, err
}

// again repeats a request that did not get through. Only when the server says so is the session over.
func (c *relayConn) again(l *limit, method, path string, body []byte) ([]byte, error) {
	ctx, done := l.begin(c.ctx)
	defer done()
	stopped := func() error {
		if c.ctx.Err() == nil && l.over() {
			return os.ErrDeadlineExceeded
		}
		return net.ErrClosed
	}
	if ctx.Err() != nil {
		return nil, stopped()
	}
	var last error
	for try := 0; try < relayTries; try++ {
		began := time.Now()
		b, code, err := c.request(ctx, method, path, body)
		switch {
		case ctx.Err() != nil:
			return nil, stopped()
		case err != nil:
			last = err
		case code == http.StatusOK:
			return b, nil
		case code == http.StatusNoContent: // nothing yet, or no room yet
			try = -1
			last = nil
			if time.Since(began) > relayPause { // the server waited, as it should
				continue
			}
		case code == http.StatusGone:
			return nil, errEnded
		case code == http.StatusNotFound:
			return nil, errors.New("the server knows no such session: the code is wrong or too old, or the server was restarted")
		case code == http.StatusTooManyRequests || code >= 500:
			last = fmt.Errorf("the server answered %d", code)
		default:
			return nil, fmt.Errorf("the server refused (%d)", code)
		}
		select {
		case <-ctx.Done():
			return nil, stopped()
		case <-time.After(max(relayPause, time.Duration(try+1)*300*time.Millisecond)):
		}
	}
	return nil, last
}

func (c *relayConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.left) == 0 {
		b, err := c.again(&c.rlimit, "GET", "/recv?after="+strconv.FormatInt(c.got, 10), nil)
		if errors.Is(err, errEnded) {
			return 0, io.EOF
		}
		if err != nil {
			return 0, err
		}
		if len(b) == 0 {
			return 0, errors.New("the server answered with nothing")
		}
		c.got += int64(len(b))
		c.left = b
	}
	n := copy(p, c.left)
	c.left = c.left[n:]
	return n, nil
}

func (c *relayConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	done := 0
	for done < len(p) {
		n := min(len(p)-done, relayChunk)
		_, err := c.again(&c.wlimit, "POST", "/send?at="+strconv.FormatInt(c.sent, 10), p[done:done+n])
		if errors.Is(err, errEnded) {
			err = net.ErrClosed
		}
		if err != nil {
			return done, err
		}
		c.sent += int64(n)
		done += n
	}
	return done, nil
}

func (c *relayConn) Close() error {
	c.close.Do(c.end)
	return nil
}

func (c *relayConn) end() {
	c.cancel()
	go func() { // tell the other side, without making anybody wait for it
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "POST", c.base+"/end", nil)
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		if resp, err := c.http.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
}

// limit is the deadline of one direction. TLS needs them to be separate: to say that it sends no more, it sets the
// one for writing to this very moment, and goes on reading.
type limit struct {
	mu    sync.Mutex
	at    time.Time
	timer *time.Timer
	stop  context.CancelFunc // of the request that is under way
}

func (l *limit) set(t time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
	l.at = t
	if !t.IsZero() {
		l.timer = time.AfterFunc(time.Until(t), func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.past() && l.stop != nil { // and not moved meanwhile
				l.stop()
			}
		})
	}
}

func (l *limit) past() bool { return !l.at.IsZero() && !time.Now().Before(l.at) }

func (l *limit) over() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.past()
}

// begin gives an operation a context that ends with the deadline.
func (l *limit) begin(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.past() {
		cancel()
	}
	l.stop = cancel
	return ctx, func() {
		l.mu.Lock()
		l.stop = nil
		l.mu.Unlock()
		cancel()
	}
}

func (c *relayConn) SetDeadline(t time.Time) error {
	c.rlimit.set(t)
	c.wlimit.set(t)
	return nil
}
func (c *relayConn) SetReadDeadline(t time.Time) error  { c.rlimit.set(t); return nil }
func (c *relayConn) SetWriteDeadline(t time.Time) error { c.wlimit.set(t); return nil }

type relayAddr struct{}

func (relayAddr) Network() string         { return "siemless" }
func (relayAddr) String() string          { return "relay" }
func (c *relayConn) LocalAddr() net.Addr  { return relayAddr{} }
func (c *relayConn) RemoteAddr() net.Addr { return relayAddr{} }
