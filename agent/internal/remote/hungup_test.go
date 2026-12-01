package remote

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

// Closing with unread data makes the system send a reset, and so does an explicit one.
func TestAResetIsAnOrdinaryEnd(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	o, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = o.(*net.TCPConn).SetLinger(0)
	o.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Read(make([]byte, 1))
	if err == nil || errors.Is(err, io.EOF) || !Ended(err) || !Ended(fmt.Errorf("wrapped: %w", err)) {
		t.Error("a reset:", err)
	}
	for _, e := range []error{errors.New("bad frame"), netscan.ErrAway, ErrNotAllowed, net.UnknownNetworkError("x")} {
		if Ended(e) {
			t.Error("counts as an ordinary end:", e)
		}
	}
	var d net.Dialer
	d.Timeout = time.Nanosecond
	if _, err := d.Dial("tcp", "127.0.0.1:1"); err == nil || Ended(err) {
		t.Error("a timeout:", err)
	}
}
