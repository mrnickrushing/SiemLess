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

	dmu   sync.Mutex
	timer *time.Timer
	late  bool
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

func (c *relayConn) request(method, path string, body []byte) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(c.ctx, relayWait)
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
func (c *relayConn) again(method string, path func() string, body []byte) ([]byte, error) {
	var last error
	for try := 0; try < relayTries; try++ {
		b, code, err := c.request(method, path(), body)
		switch {
		case c.ctx.Err() != nil:
			return nil, c.gone()
		case err != nil:
			last = err
		case code == http.StatusOK:
			return b, nil
		case code == http.StatusNoContent: // nothing yet, or no room yet
			try = -1
			last = nil
			continue
		case code == http.StatusGone:
			return nil, errEnded
		case code == http.StatusTooManyRequests || code >= 500:
			last = fmt.Errorf("the server answered %d", code)
		default:
			return nil, fmt.Errorf("the server refused (%d)", code)
		}
		select {
		case <-c.ctx.Done():
			return nil, c.gone()
		case <-time.After(time.Duration(try+1) * 300 * time.Millisecond):
		}
	}
	return nil, last
}

func (c *relayConn) gone() error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if c.late {
		return os.ErrDeadlineExceeded
	}
	return net.ErrClosed
}

func (c *relayConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.left) == 0 {
		b, err := c.again("GET", func() string { return "/recv?after=" + strconv.FormatInt(c.got, 10) }, nil)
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
		_, err := c.again("POST", func() string { return "/send?at=" + strconv.FormatInt(c.sent, 10) }, p[done:done+n])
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
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if c.ctx.Err() != nil {
		return nil
	}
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
	return nil
}

// SetDeadline ends the whole connection when the time comes. That is all TLS needs it for here: it sets one for its
// last words, and gives up.
func (c *relayConn) SetDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if !t.IsZero() {
		c.timer = time.AfterFunc(time.Until(t), func() {
			c.dmu.Lock()
			c.late = true
			c.dmu.Unlock()
			c.Close()
		})
	}
	return nil
}

func (c *relayConn) SetReadDeadline(t time.Time) error  { return c.SetDeadline(t) }
func (c *relayConn) SetWriteDeadline(t time.Time) error { return c.SetDeadline(t) }

type relayAddr struct{}

func (relayAddr) Network() string         { return "siemless" }
func (relayAddr) String() string          { return "relay" }
func (c *relayConn) LocalAddr() net.Addr  { return relayAddr{} }
func (c *relayConn) RemoteAddr() net.Addr { return relayAddr{} }
