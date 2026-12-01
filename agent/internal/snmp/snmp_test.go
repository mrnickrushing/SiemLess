package snmp

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

func unhex(s string) []byte { b, _ := hex.DecodeString(s); return b }

// RFC 3414 A.3.2 for SHA-1. The SHA-256 value is checked against Net-SNMP in TestAgainstRealAgent.
func TestKeyLocalization(t *testing.T) {
	engine := unhex("000000000000000000000002")
	if k := passwordKey(sha1.New, "maplesyrup", engine); !bytes.Equal(k, unhex("6695febc9288e36282235fc7151f128497b38f3f")) {
		t.Errorf("%x", k)
	}
	if k := passwordKey(sha256.New, "maplesyrup", engine); len(k) != 32 {
		t.Error(len(k))
	}
}

func TestIntegersAndOIDsSurviveTheRoundTrip(t *testing.T) {
	for _, v := range []int64{0, 1, -1, 127, 128, -128, -129, 255, 256, 65535, 1 << 31, -(1 << 31), 1<<62 + 5} {
		if got, rest, err := wantInt(integer(v)); got != v || err != nil || len(rest) != 0 {
			t.Error(v, got, err)
		}
	}
	for _, s := range []string{"1.3.6.1.2.1.1.1.0", "1.0.8802.1.1.2.1.4.1.1.5", "1.3.6.1.4.1.4294967295.128.127.16384"} {
		b, _, err := want(encodeOID(Parse(s)), tOID)
		if o, err2 := decodeOID(b); err != nil || err2 != nil || o.String() != s {
			t.Error(s, o, err, err2)
		}
	}
}

func TestMalformedInputIsAnError(t *testing.T) {
	good := tlv(tSeq, integer(1), tlv(tOctets, []byte("c")), tlv(pReply, integer(7), integer(0), integer(0),
		tlv(tSeq, tlv(tSeq, encodeOID(Parse("1.3.6.1.2.1.1.5.0")), tlv(tOctets, []byte("x"))))))
	s := &Client{cred: Credential{Community: "c"}}
	if p, err := s.unwrap(good, 7); err != nil || string(p.vars[0].Value.Bytes) != "x" {
		t.Fatal(p, err)
	}
	for i := range good { // cut short, or with any byte changed: never a panic
		_, _ = s.unwrap(good[:i], 7)
		for _, x := range []byte{0x00, 0x7f, 0x80, 0x84, 0xff} {
			b := append([]byte{}, good...)
			b[i] = x
			_, _ = s.unwrap(b, 7)
		}
	}
	for _, bad := range [][]byte{nil, {0x30}, {0x30, 0x80}, {0x30, 0x84, 1, 1, 1, 1}, {0x30, 5, 2, 1, 1}} {
		if _, err := s.unwrap(bad, 7); err == nil {
			t.Error(bad)
		}
	}
}

func FuzzAnswers(f *testing.F) {
	f.Add([]byte{0x30, 3, 2, 1, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = (&Client{cred: Credential{Community: "c"}}).unwrap(b, 1)
		c := &Client{cred: Credential{User: "u"}, auth: authProtos["sha"], authKey: make([]byte, 20), privKey: make([]byte, 20), engine: []byte("12345")}
		_, _ = c.open(b, 1, true)
		_, _ = c.open(b, 1, false)
	})
}

func TestCredentials(t *testing.T) {
	for _, bad := range []Credential{{}, {Community: "c", User: "u"}, {User: "u", Auth: "md5", AuthPassword: "12345678"},
		{User: "u", Auth: "sha", AuthPassword: "short"}, {User: "u", Auth: "sha", AuthPassword: "12345678", PrivPassword: "x"}, {User: "u"}} {
		if bad.Validate() == nil {
			t.Errorf("%+v", bad)
		}
	}
}

// fake answers v2c requests on loopback.
func fake(t *testing.T, answer func(req []byte) []byte) (netip.Addr, int) {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := answer(append([]byte{}, buf[:n]...)); out != nil {
				_, _ = c.WriteTo(out, from)
			}
		}
	}()
	return netip.MustParseAddr("127.0.0.1"), c.LocalAddr().(*net.UDPAddr).Port
}

func requestID(b []byte) int64 {
	b, _, _ = want(b, tSeq)
	_, b, _ = wantInt(b)
	_, b, _ = want(b, tOctets)
	_, b, _, _ = next(b)
	id, _, _ := wantInt(b)
	return id
}

func reply(id int64, community string, vars ...[]byte) []byte {
	return tlv(tSeq, integer(1), tlv(tOctets, []byte(community)), tlv(pReply, integer(id), integer(0), integer(0), tlv(tSeq, bytes.Join(vars, nil))))
}

func vb(oid string, v int64) []byte { return tlv(tSeq, encodeOID(Parse(oid)), integer(v)) }

func TestWalksEndWhateverTheDeviceSays(t *testing.T) {
	col, ctx := Parse("1.3.6.1.2.1.2.2.1.10"), context.Background()
	for name, f := range map[string]func(id int64) []byte{
		"always the same":   func(id int64) []byte { return reply(id, "c", vb(col.String()+".1", 1)) },
		"backwards":         func(id int64) []byte { return reply(id, "c", vb(col.String()+".2", 1), vb(col.String()+".1", 1)) },
		"elsewhere":         func(id int64) []byte { return reply(id, "c", vb("1.3.6.1.2.1.3.1.0", 1)) },
		"nothing":           func(id int64) []byte { return reply(id, "c") },
		"another request":   func(id int64) []byte { return reply(id+1, "c", vb(col.String()+".1", 1)) },
		"another community": func(id int64) []byte { return reply(id, "x", vb(col.String()+".1", 1)) },
		"garbage":           func(id int64) []byte { return []byte("hello") },
	} {
		ip, port := fake(t, func(b []byte) []byte { return f(requestID(b)) })
		s, err := Dial(ctx, ip, Credential{Community: "c", Port: port}, always)
		if err != nil {
			t.Fatal(err)
		}
		s.timeout = 100 * time.Millisecond
		rows, _ := s.Walk(ctx, col, 100)
		if len(rows) > 1 {
			t.Errorf("%s: %v", name, rows)
		}
		s.Close()
	}
	n := int64(0)
	ip, port := fake(t, func(b []byte) []byte {
		n++
		return reply(requestID(b), "c", vb(col.String()+"."+strconv.FormatInt(n, 10), n))
	})
	s, _ := Dial(ctx, ip, Credential{Community: "c", Port: port}, always)
	if rows, err := s.Walk(ctx, col, 50); len(rows) != 50 || err != nil {
		t.Error(len(rows), err)
	}
}

// TestAgainstRealAgent talks to Net-SNMP when SNMP_TEST gives "host:port" (see agent/README.md).
func TestAgainstRealAgent(t *testing.T) {
	at, err := netip.ParseAddrPort(os.Getenv("SNMP_TEST"))
	if err != nil {
		t.Skip("SNMP_TEST is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	name := Parse("1.3.6.1.2.1.1.5.0")
	ok := map[string]Credential{"v2c": {Community: "test-public"},
		"v3 sha aes":    {User: "u-sha-aes", Auth: "sha", AuthPassword: "authpass123", PrivPassword: "privpass123"},
		"v3 sha256 aes": {User: "u-sha256-aes", Auth: "sha256", AuthPassword: "authpass123", PrivPassword: "privpass123"},
		"v3 sha256":     {User: "u-sha256", Auth: "sha256", AuthPassword: "authpass123"}}
	for what, c := range ok {
		c.Port = int(at.Port())
		s, err := Dial(ctx, at.Addr(), c, always)
		if err != nil {
			t.Error(what, err)
			continue
		}
		v, err := s.Get(ctx, name, Parse("1.3.6.1.9.9.9"))
		rows, werr := s.Walk(ctx, Parse("1.3.6.1.2.1.2.2.1.2"), 100)
		if err != nil || werr != nil || string(v[name.String()].Bytes) != "lab-switch" || v["1.3.6.1.9.9.9"].Ok() || len(rows) == 0 {
			t.Error(what, v, err, rows, werr)
		}
		s.when, s.boots = s.when+100000, s.boots+3 // a clock that is off is corrected
		if v, err = s.Get(ctx, name); c.User != "" && (err != nil || !v[name.String()].Ok()) {
			t.Error(what, "clock", err)
		}
		s.Close()
	}
	for what, c := range map[string]Credential{"user": {User: "nobody", Auth: "sha", AuthPassword: "authpass123"},
		"password": {User: "u-sha256-aes", Auth: "sha256", AuthPassword: "wrongpass123", PrivPassword: "privpass123"},
		"priv":     {User: "u-sha-aes", Auth: "sha", AuthPassword: "authpass123", PrivPassword: "wrongpass123"}, "community": {Community: "nope"}} {
		c.Port = int(at.Port())
		s, err := Dial(ctx, at.Addr(), c, always)
		if err != nil {
			continue
		}
		s.timeout = 300 * time.Millisecond
		if v, err := s.Get(ctx, name); err == nil {
			t.Error(what, "was accepted", v)
		}
		s.Close()
	}
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func always() error { return nil }

func TestEveryPacketIsAskedAboutFirst(t *testing.T) {
	col, ctx, gone := Parse("1.3.6.1.2.1.2.2.1.10"), context.Background(), errors.New("gone")
	var mu sync.Mutex
	for name, c := range map[string]struct {
		allowed int
		answers bool
		cred    Credential
	}{"never": {0, true, Credential{Community: "c"}}, "in the middle of a walk": {3, true, Credential{Community: "c"}},
		"before a repeat":         {1, false, Credential{Community: "c"}},
		"before asking who it is": {0, true, Credential{User: "u", Auth: "sha256", AuthPassword: "authpass123", PrivPassword: "privpass123"}}} {
		asked, got := 0, 0
		ip, port := fake(t, func(b []byte) []byte {
			mu.Lock()
			defer mu.Unlock()
			if got++; !c.answers {
				return nil
			}
			return reply(requestID(b), "c", vb(col.String()+"."+strconv.Itoa(got), 1))
		})
		c.cred.Port = port
		s, err := Dial(ctx, ip, c.cred, func() error {
			if asked++; asked > c.allowed {
				return gone
			}
			return nil
		})
		if err == nil {
			s.timeout = 100 * time.Millisecond
			_, err = s.Walk(ctx, col, 50)
			s.Close()
		}
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		if !errors.Is(err, gone) || got != c.allowed {
			t.Errorf("%s: %v after %d packets", name, err, got)
		}
		mu.Unlock()
	}
}
