package netscan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func lab(may func() error) (*asker, *facts) {
	return &asker{netip.MustParseAddr("127.0.0.1"), may, context.Background()}, &facts{}
}
func yes() error { return nil }
func has(t *testing.T, f *facts, want ...string) {
	t.Helper()
	all := ""
	for _, x := range f.list {
		all += x.Section + "|" + x.Label + "|" + x.Value + "\n"
	}
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("no %q in\n%s", w, all)
		}
	}
}

func TestAWebPageIsReadAndNotFollowed(t *testing.T) {
	var elsewhere atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Store(true) }))
	defer other.Close()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Lab/1")
		w.Header().Set("Location", other.URL)
		w.WriteHeader(302)
		fmt.Fprint(w, "<TITLE>Lab &lt;x&gt;\n</title>")
	})
	s, tl := httptest.NewServer(h), httptest.NewTLSServer(h)
	defer s.Close()
	defer tl.Close()
	a, f := lab(yes)
	a.web(f, "w", "http", s.Listener.Addr().(*net.TCPAddr).Port)
	p := tl.Listener.Addr().(*net.TCPAddr).Port
	a.web(f, "s", "https", p)
	a.tls(f, "s", p)
	has(t, f, "w|Software|Lab/1", "w|Title|Lab <x>", "s|Software|Lab/1", "s|Encryption|TLS 1.3", "s|Valid for|example.com", "s|Issued to|")
	if elsewhere.Load() {
		t.Error("a redirect was followed")
	}
}

func TestNothingIsSentOnceItMayNot(t *testing.T) {
	gone := errors.New("gone")
	for allowed := 0; allowed < 2; allowed++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan string, 4)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
				s, _ := bufio.NewReader(c).ReadString('\n')
				got <- s
				c.Close()
			}
		}()
		n := 0
		a, f := lab(func() error {
			if n++; n > allowed { // 1: it may connect, and not send
				return gone
			}
			return nil
		})
		a.web(f, "w", "http", l.Addr().(*net.TCPAddr).Port)
		select {
		case s := <-got:
			if s != "" {
				t.Errorf("sent %q", s)
			}
		case <-time.After(700 * time.Millisecond):
		}
		l.Close()
		if len(f.list) != 0 {
			t.Error(f.list)
		}
	}
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	n := 0
	a, _ := lab(func() error {
		if n++; n > 2 { // the socket and the first question
			return gone
		}
		return nil
	})
	a.udp(u.LocalAddr().(*net.UDPAddr).Port, []byte("q"), 100*time.Millisecond, false)
	_ = u.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	count, b := 0, make([]byte, 10)
	for {
		if _, _, err := u.ReadFrom(b); err != nil {
			break
		}
		count++
	}
	if count != 1 {
		t.Errorf("%d questions, though only one was allowed", count)
	}
	if _, err := inspect(context.Background(), netip.MustParseAddr("127.0.0.1"), func() error { return gone }, false); !errors.Is(err, gone) {
		t.Error(err)
	}
}

func TestInspectRefusesWhatIsNotListed(t *testing.T) {
	allow, err := ParseAllow([]string{"192.168.1.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"127.0.0.1", "8.8.8.8", "192.168.2.1", "name"} {
		if _, err := Inspect(context.Background(), allow, &Home{}, ip, false); err == nil {
			t.Error(ip)
		}
	}
}

func TestADescriptionElsewhereIsNotFetched(t *testing.T) {
	a, _ := lab(yes)
	c := a.client()
	if _, err := c.Get("http://127.0.0.2:1/"); err == nil || !strings.Contains(err.Error(), "another address") {
		t.Error(err)
	}
	if _, err := c.Get("http://localhost:1/"); err == nil || !strings.Contains(err.Error(), "another address") {
		t.Error(err)
	}
}

func TestEveryPortFitsTheTime(t *testing.T) {
	if all := 65536 / portWorkers * connTimeout; all > portsIn || portsIn >= askIn || askIn+time.Minute > inspectIn {
		t.Error(all)
	}
}

func TestNothingIsSentToAQuietPort(t *testing.T) {
	a, _ := lab(yes)
	for p := range quietPorts {
		if _, err := a.client().Get("http://127.0.0.1:" + strconv.Itoa(p) + "/"); err == nil || !strings.Contains(err.Error(), "nothing is sent") {
			t.Error(p, err)
		}
	}
}

func TestFactsAreTidyAndBounded(t *testing.T) {
	f := &facts{}
	f.add("a\x00b", "x", "1‮2\n\n 3\xff")
	f.add("a\x00b", "x", "1‮2\n\n 3\xff")
	f.add("s", "", "x")
	f.add("s", "x", " \n")
	has(t, f, "a b|x|1 2 3")
	if len(f.list) != 1 {
		t.Error(f.list)
	}
	for i := 0; i < 1000; i++ {
		f.add("s", "x", strings.Repeat("é", 400)+fmt.Sprint(i))
		f.add("s", "x", fmt.Sprint(i))
	}
	if len(f.list) != maxFacts || len([]rune(f.list[1].Value)) != 300 {
		t.Error(len(f.list))
	}
}

func FuzzAnswers(z *testing.F) {
	for _, s := range [][]byte{nbQuery, snmpQuery, dnsQuery("_services._dns-sd._udp.local", 12, 1), smbHeader(1, 1), []byte("NTLMSSP\x00\x02\x00\x00\x00" + strings.Repeat("\x10", 60)), {0x51, 0x53, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 12}} {
		z.Add(s)
		if len(s) > 3 {
			r := append([]byte{}, s...)
			r[2] |= 0x80
			z.Add(r)
		}
	}
	z.Fuzz(func(t *testing.T, b []byte) {
		a, f := lab(yes)
		a.bonjour(f, b)
		nbFacts(f, b)
		snmpFacts(f, b)
		smbFacts(f, b)
		ippFacts(f, b)
		jsonFacts(f, "x", b)
		xmlFacts(f, "x", string(b))
	})
}
