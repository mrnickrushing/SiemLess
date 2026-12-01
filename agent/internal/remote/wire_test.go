package remote

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func FuzzMux(f *testing.F) {
	fr := func(k byte, s uint32, d ...byte) []byte {
		var b bytes.Buffer
		_ = newWire(&b).send(k, s, d)
		return b.Bytes()
	}
	f.Add(bytes.Join([][]byte{fr('O', 1), fr('D', 1, 1, 2, 3), fr('W', 1, 0, 0, 0, 1), fr('C', 1), fr('B', 1)}, nil))
	f.Add(bytes.Join([][]byte{fr('O', 1), fr('O', 2), fr('B', 1), fr('D', 1, 1), fr('P', 0)}, nil))
	f.Add(fr('W', 1, 0xff, 0xff, 0xff, 0xff))
	f.Add([]byte{'D', 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, in []byte) {
		m := newMux(newWire(struct {
			io.Reader
			io.Writer
		}{bytes.NewReader(in), io.Discard}), func() (net.Conn, error) {
			a, b := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, b) }()
			return a, nil
		}, func() {})
		done := make(chan error, 1)
		go func() { done <- m.run() }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("ended without saying why")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("hangs")
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if len(m.m) != 0 {
			t.Fatal("connections stay behind")
		}
	})
}

func FuzzHello(f *testing.F) {
	f.Add([]byte(`{"kind":"tunnel","target":"127.0.0.1:1"}`))
	f.Add([]byte(`{"kind":"terminal","cols":-1}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		var b bytes.Buffer
		if newWire(&b).send(frameHello, 0, in) != nil {
			return
		}
		h, err := newWire(&b).readHello()
		if err == nil {
			_, _ = Config{Tunnels: []string{"127.0.0.1:80"}}.tunnelTo(h.Target, nil)
		}
	})
}

func TestFramesAreBounded(t *testing.T) {
	var b bytes.Buffer
	if newWire(&b).send(frameData, 1, make([]byte, maxFrame+1)) == nil || b.Len() != 0 {
		t.Fatal("sent")
	}
	if err := newWire(&b).send(frameData, 7, make([]byte, maxFrame)); err != nil {
		t.Fatal(err)
	}
	if f, err := newWire(&b).next(); err != nil || f.kind != frameData || f.stream != 7 || len(f.data) != maxFrame {
		t.Fatal(err)
	}
	if _, err := newWire(bytes.NewBuffer([]byte{'D', 0, 0, 0, 1, 0, 0, 0x80, 1})).next(); err == nil || err == io.EOF {
		t.Fatal(err)
	}
}

func TestAConnectionsNumberIsUsedOnce(t *testing.T) {
	var b bytes.Buffer
	w := newWire(&b)
	_, _, _ = w.send(frameOpen, 5, nil), w.send(frameReset, 5, nil), w.send(frameOpen, 5, nil)
	m := newMux(w, func() (net.Conn, error) { return nil, io.EOF }, func() {})
	m.w = newWire(struct {
		io.Reader
		io.Writer
	}{&b, io.Discard})
	if err := m.run(); err == nil || err.Error() != "bad frame" {
		t.Fatal(err)
	}
}
