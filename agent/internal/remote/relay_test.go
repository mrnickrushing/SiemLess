package remote

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeRelay is the server's side: one pipe for each direction, positions counted, and all that can go wrong on the way.
type fakeRelay struct {
	mu    sync.Mutex
	pipe  map[string][]byte // what each side has sent
	over  bool
	fault func() bool
	calls atomic.Int64
	bad   atomic.Int64
}

func (f *fakeRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	side, what := r.PathValue("side"), r.PathValue("what")
	if r.Header.Get("Authorization") != "Bearer token-"+side {
		f.bad.Add(1)
		w.WriteHeader(403)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	lose := f.fault != nil && what != "end" && f.fault()
	if lose && mrand.Intn(2) == 0 { // the request never got here
		w.WriteHeader(502)
		return
	}
	pos, _ := strconv.Atoi(r.URL.Query().Get("at") + r.URL.Query().Get("after"))
	status, answer := f.handle(side, what, pos, body)
	if lose { // it did, but the answer is lost
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			c.Close()
		}
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(answer)
}

func (f *fakeRelay) handle(side, what string, pos int, body []byte) (int, []byte) {
	end := time.Now().Add(300 * time.Millisecond)
	for {
		f.mu.Lock()
		switch {
		case what == "end":
			f.over = true
			f.mu.Unlock()
			return 204, nil
		case what == "send" && f.over:
			f.mu.Unlock()
			return 410, nil
		case what == "send":
			have := f.pipe[side]
			if pos > len(have) || pos+len(body) < len(have) || !bytes.Equal(have[pos:], body[:len(have)-pos]) {
				f.bad.Add(1)
			}
			if pos+len(body) > len(have) {
				f.pipe[side] = append(have[:pos:pos], body...)
			}
			f.mu.Unlock()
			return 200, nil
		default:
			other := map[string]string{"a": "b", "b": "a"}[side]
			if have := f.pipe[other]; pos < len(have) {
				b := have[pos:min(len(have), pos+relayChunk)]
				f.mu.Unlock()
				return 200, b
			}
			if f.over {
				f.mu.Unlock()
				return 410, nil
			}
		}
		f.mu.Unlock()
		if time.Now().After(end) {
			return 204, nil
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func relayPair(t *testing.T, f *fakeRelay) (a, b net.Conn) {
	t.Helper()
	f.pipe = map[string][]byte{}
	m := http.NewServeMux()
	m.Handle("/x/{side}/{what}", f)
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	one := func(side string) net.Conn {
		c := Relay(context.Background(), srv.Client(), srv.URL+"/x/"+side, "token-"+side)
		t.Cleanup(func() { c.Close() })
		return c
	}
	return one("a"), one("b")
}

func TestRelayLosesAndDoublesNothing(t *testing.T) {
	var rnd sync.Mutex
	r := mrand.New(mrand.NewSource(7))
	run := 0
	f := &fakeRelay{fault: func() bool { // a fifth goes wrong, but never more in a row than is tried again
		rnd.Lock()
		defer rnd.Unlock()
		if r.Intn(5) == 0 && run < 2 {
			run++
			return true
		}
		run = 0
		return false
	}}
	a, b := relayPair(t, f)
	want := make([]byte, 1<<20)
	_, _ = rand.Read(want)
	var wg sync.WaitGroup
	for _, p := range [][2]net.Conn{{a, b}, {b, a}} {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for rest := want; len(rest) > 0; {
				n := min(len(rest), 100_000)
				if m, err := p[0].Write(rest[:n]); err != nil || m != n {
					t.Error(m, err)
					return
				}
				rest = rest[n:]
			}
		}()
		go func() {
			defer wg.Done()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(p[1], got); err != nil || !bytes.Equal(got, want) {
				t.Error("not what was sent", err)
			}
		}()
	}
	wg.Wait()
	if f.bad.Load() != 0 {
		t.Fatal(f.bad.Load())
	}
}

func TestRelayEnd(t *testing.T) {
	a, b := relayPair(t, &fakeRelay{})
	_, _ = a.Write([]byte("last words"))
	a.Close()
	a.Close()
	got, err := io.ReadAll(b)
	if string(got) != "last words" || err != nil {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := b.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if _, err := a.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if n, err := b.Read(nil); n != 0 || err != nil {
		t.Fatal(n, err)
	}
}

func TestRelayDeadline(t *testing.T) {
	a, b := relayPair(t, &fakeRelay{})
	_ = a.SetDeadline(time.Now().Add(50 * time.Millisecond))
	_ = a.SetDeadline(time.Time{})     // taken back
	_ = a.SetWriteDeadline(time.Now()) // only for writing, as TLS does when it has nothing more to say
	time.Sleep(20 * time.Millisecond)
	if _, err := a.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	_ = a.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	began := time.Now()
	if _, err := a.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if d := time.Since(began); d < 100*time.Millisecond || d > 5*time.Second {
		t.Fatal(d)
	}
	_ = a.SetDeadline(time.Time{}) // a deadline that has passed can be moved, and nothing is lost
	if _, err := b.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(a, got); err != nil || string(got) != "late" {
		t.Fatal(string(got), err)
	}
}

func TestRelayAgainstABadServer(t *testing.T) {
	var calls atomic.Int64
	var answer atomic.Value
	seen := make(chan string, 100)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen <- r.Header.Get("Authorization") }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/recv" {
			calls.Add(1)
		}
		answer.Load().(func(http.ResponseWriter))(w)
	}))
	defer srv.Close()
	read := func(f func(http.ResponseWriter), d time.Duration) error {
		t.Helper()
		calls.Store(0)
		answer.Store(f)
		c := Relay(context.Background(), srv.Client(), srv.URL, "t")
		_ = c.SetDeadline(time.Now().Add(d))
		defer c.Close()
		_, err := c.Read(make([]byte, 10))
		if err == nil {
			t.Error("no error")
		}
		return err
	}
	for name, f := range map[string]func(http.ResponseWriter){
		"too much": func(w http.ResponseWriter) { _, _ = w.Write(make([]byte, relayChunk+1)) },
		"nothing":  func(w http.ResponseWriter) { w.WriteHeader(200) },
		"refused":  func(w http.ResponseWriter) { w.WriteHeader(403) },
		"redirect": func(w http.ResponseWriter) { w.Header().Set("Location", other.URL); w.WriteHeader(307) },
	} {
		if err := read(f, 10*time.Second); errors.Is(err, io.EOF) {
			t.Error(name, err)
		}
	}
	select {
	case <-seen:
		t.Fatal("the token went to another server")
	default:
	}
	// "Nothing yet", at once, again and again: a few requests a second are no harm.
	read(func(w http.ResponseWriter) { w.WriteHeader(204) }, time.Second)
	if n := calls.Load(); n < 2 || n > 8 {
		t.Fatal(n, "requests in a second")
	}
	// Broken for good: it gives up.
	read(func(w http.ResponseWriter) { w.WriteHeader(503) }, 30*time.Second)
	if n := calls.Load(); n != relayTries {
		t.Fatal(n)
	}
}

// The whole way, as it is used: TLS over the relay. Saying "no more" must not end what still comes the other way.
func TestSessionOverTheRelay(t *testing.T) {
	agent, laptop := relayKey(t), relayKey(t)
	for range 10 {
		a, b := relayPair(t, &fakeRelay{})
		cfg := Config{Approvers: []Approver{{Name: "laptop", Key: Public(laptop)}}}
		done := make(chan error, 1)
		go func() {
			c, who, err := Accept(context.Background(), a, agent, cfg)
			if err == nil && who != "laptop" {
				err = errors.New(who)
			}
			if err == nil {
				_, _ = c.Write([]byte("bye"))
				_ = c.CloseWrite()
				var got []byte
				if got, err = io.ReadAll(c); err == nil && string(got) != "answer" {
					err = errors.New("got " + string(got))
				}
			}
			done <- err
		}()
		c, err := Connect(context.Background(), b, laptop, Public(agent))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(c); string(got) != "bye" || err != nil {
			t.Fatal(string(got), err)
		}
		time.Sleep(50 * time.Millisecond)
		_, _ = c.Write([]byte("answer"))
		c.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func relayKey(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
