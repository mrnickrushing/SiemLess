package snmp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Credential says how to read one device. It stays in the agent's own configuration.
type Credential struct {
	Devices      []string `json:"devices"`             // the only addresses it is ever sent to
	Community    string   `json:"community,omitempty"` // v2c
	User         string   `json:"user,omitempty"`      // v3
	Auth         string   `json:"auth,omitempty"`      // sha or sha256
	AuthPassword string   `json:"auth_password,omitempty"`
	PrivPassword string   `json:"priv_password,omitempty"` // AES-128; without it values are readable on the network
	Port         int      `json:"port,omitempty"`
}

// Validate checks everything but the devices.
func (c Credential) Validate() error {
	if c.Port < 0 || c.Port > 65535 {
		return errors.New("snmp: bad port")
	}
	if c.Community != "" && c.User != "" {
		return errors.New("snmp: give either a community (v2c) or a user (v3)")
	}
	if c.Community != "" {
		return nil
	}
	if c.User == "" || len(c.User) > 32 {
		return errors.New("snmp: give a community (v2c) or a user of up to 32 characters (v3)")
	}
	if _, ok := authProtos[c.Auth]; !ok {
		return errors.New(`snmp: auth is "sha" or "sha256"`)
	}
	if len(c.AuthPassword) < 8 || (c.PrivPassword != "" && len(c.PrivPassword) < 8) {
		return errors.New("snmp: v3 passwords have at least 8 characters")
	}
	return nil
}

const (
	tries    = 2
	bulkRows = 20
	maxMsg   = 65507
)

// Client reads one device.
type Client struct {
	cred    Credential
	conn    net.Conn
	timeout time.Duration
	may     func() error // asked right before every packet, repeats included
	id      int32

	auth             authProto
	engine           []byte
	boots, when      uint32
	synced           time.Time
	authKey, privKey []byte
	salt             uint64
	bulk             int64
}

// errDenied means the device answered, but not with what was asked.
var errDenied = errors.New("the device refuses these SNMP credentials")

// ErrSilent means nothing answered.
var ErrSilent = errors.New("the device does not answer SNMP")

// Dial prepares reading a device. may is asked right before every packet, since each can hold the community. The socket is connected, so answers from other addresses are dropped by the system.
func Dial(ctx context.Context, ip netip.Addr, c Credential, may func() error) (*Client, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	port := c.Port
	if port == 0 {
		port = 161
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", netip.AddrPortFrom(ip, uint16(port)).String())
	if err != nil {
		return nil, err
	}
	s := &Client{cred: c, conn: conn, timeout: 2 * time.Second, may: may, bulk: bulkRows}
	r := random(12)
	s.id = int32(binary.BigEndian.Uint32(r) & 0x3fffffff)
	s.salt = binary.BigEndian.Uint64(r[4:])
	if c.User != "" {
		s.auth = authProtos[c.Auth]
		if err := s.discover(ctx); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Client) Close() { s.conn.Close() }

// exchange sends a message until an answer is accepted. accept returns false for an answer to something else.
func (s *Client) exchange(ctx context.Context, build func() ([]byte, error), accept func([]byte) (bool, error)) error {
	buf := make([]byte, maxMsg)
	for i := 0; i < tries; i++ {
		msg, err := build()
		if err != nil {
			return err
		}
		if err := s.may(); err != nil {
			return err
		}
		if _, err := s.conn.Write(msg); err != nil && ctx.Err() == nil {
			return ErrSilent
		}
		deadline := time.Now().Add(s.timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = s.conn.SetReadDeadline(deadline)
		for ctx.Err() == nil {
			n, err := s.conn.Read(buf)
			if err != nil {
				break
			}
			if ok, err := accept(buf[:n]); ok || (err != nil && !errors.Is(err, errBER)) {
				return err
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return ErrSilent
}

func (s *Client) request(ctx context.Context, kind byte, a, b int64, oids []OID) (pdu, error) {
	var out pdu
	resynced := false
	for {
		s.id++
		id, again := int64(s.id), false
		body := encodePDU(kind, id, a, b, oids)
		err := s.exchange(ctx, func() ([]byte, error) { return s.wrap(body, id) }, func(msg []byte) (bool, error) {
			p, err := s.unwrap(msg, id)
			if err != nil {
				return false, err
			}
			if p.kind == pReport {
				if !resynced && s.cred.User != "" && reason(p) == notInTime {
					resynced, again = true, true
					return true, nil
				}
				return false, reportError(p)
			}
			if p.id != id {
				return false, nil
			}
			out = p
			return true, nil
		})
		if err != nil || !again {
			return out, err
		}
	}
}

func (s *Client) wrap(body []byte, id int64) ([]byte, error) {
	if s.cred.User == "" {
		return tlv(tSeq, integer(1), tlv(tOctets, []byte(s.cred.Community)), body), nil
	}
	when := s.when + uint32(time.Since(s.synced)/time.Second)
	return s.v3(id, s.boots, when, body, true)
}

func (s *Client) unwrap(msg []byte, id int64) (pdu, error) {
	if s.cred.User != "" {
		return s.open(msg, id, true)
	}
	b, _, err := want(msg, tSeq)
	if err != nil {
		return pdu{}, err
	}
	v, b, err := wantInt(b)
	if err != nil || v != 1 {
		return pdu{}, errBER
	}
	com, b, err := want(b, tOctets)
	if err != nil || string(com) != s.cred.Community {
		return pdu{}, errBER
	}
	return decodePDU(b)
}

const (
	flagAuth   = 1
	flagPriv   = 2
	flagReport = 4
)

func (s *Client) v3(id int64, boots, when uint32, body []byte, secure bool) ([]byte, error) {
	flags := byte(flagReport)
	var user, mac, salt []byte
	scoped := tlv(tSeq, tlv(tOctets, s.engine), tlv(tOctets), body)
	if secure {
		flags |= flagAuth
		user, mac = []byte(s.cred.User), make([]byte, s.auth.size)
		if s.privKey != nil {
			flags |= flagPriv
			s.salt++
			salt = binary.BigEndian.AppendUint64(nil, s.salt)
			enc, err := cfb(s.privKey, boots, when, salt, scoped, true)
			if err != nil {
				return nil, err
			}
			scoped = tlv(tOctets, enc)
		}
	}
	build := func(mac []byte) []byte {
		sec := tlv(tSeq, tlv(tOctets, s.engine), integer(int64(boots)), integer(int64(when)), tlv(tOctets, user), tlv(tOctets, mac), tlv(tOctets, salt))
		return tlv(tSeq, integer(3), tlv(tSeq, integer(id), integer(maxMsg), tlv(tOctets, []byte{flags}), integer(3)), tlv(tOctets, sec), scoped)
	}
	msg := build(mac)
	if secure {
		msg = build(s.auth.mac(s.authKey, msg)) // same length, so nothing moves
	}
	return msg, nil
}

// open reads a v3 message. Unless it is the answer to discovery, or a report that cannot be authenticated, it has to
// carry a valid code.
func (s *Client) open(msg []byte, id int64, secure bool) (p pdu, err error) {
	total := msg
	b, _, err := want(msg, tSeq)
	if err != nil {
		return
	}
	v, b, err := wantInt(b)
	if err != nil || v != 3 {
		return p, errBER
	}
	head, b, err := want(b, tSeq)
	if err != nil {
		return
	}
	mid, head, err := wantInt(head)
	if err != nil || mid != id {
		return p, errBER
	}
	if _, head, err = wantInt(head); err != nil {
		return
	}
	fl, _, err := want(head, tOctets)
	if err != nil || len(fl) != 1 {
		return p, errBER
	}
	sec, b, err := want(b, tOctets)
	if err != nil {
		return
	}
	if sec, _, err = want(sec, tSeq); err != nil {
		return
	}
	engine, sec, err := want(sec, tOctets)
	if err != nil {
		return
	}
	boots, sec, err := wantInt(sec)
	if err != nil {
		return
	}
	when, sec, err := wantInt(sec)
	if err != nil || boots < 0 || when < 0 || boots > 0x7fffffff || when > 0x7fffffff {
		return p, errBER
	}
	user, sec, err := want(sec, tOctets)
	if err != nil {
		return
	}
	mac, sec, err := want(sec, tOctets)
	if err != nil {
		return
	}
	salt, _, err := want(sec, tOctets)
	if err != nil {
		return
	}
	authed := false
	if secure && fl[0]&flagAuth != 0 {
		if !bytes.Equal(engine, s.engine) || string(user) != s.cred.User || len(mac) != s.auth.size {
			return p, errBER
		}
		// The code is calculated with zeros in its place. mac is a part of msg, so its position is known.
		at := cap(total) - cap(mac)
		clear := append([]byte{}, total...)
		if at < 0 || at+len(mac) > len(clear) {
			return p, errBER
		}
		copy(clear[at:], make([]byte, len(mac)))
		if !hmac.Equal(mac, s.auth.mac(s.authKey, clear)) {
			return p, errBER
		}
		authed = true
	}
	if fl[0]&flagPriv != 0 {
		if !authed || s.privKey == nil || len(salt) != 8 {
			return p, errBER
		}
		enc, _, err := want(b, tOctets)
		if err != nil {
			return p, err
		}
		if b, err = cfb(s.privKey, uint32(boots), uint32(when), salt, enc, false); err != nil {
			return p, err
		}
	} else if authed && s.privKey != nil {
		if p, err = scopedPDU(b); err != nil || p.kind != pReport {
			return pdu{}, errBER // a private question is not answered in the clear
		}
	}
	if p, err = scopedPDU(b); err != nil {
		return
	}
	if !secure {
		if p.kind != pReport || len(engine) < 5 || len(engine) > 32 {
			return p, errBER
		}
		s.engine, s.boots, s.when, s.synced = append([]byte{}, engine...), uint32(boots), uint32(when), time.Now()
		return p, nil
	}
	if !authed && p.kind != pReport {
		return pdu{}, errBER
	}
	if authed && reason(p) == notInTime && p.kind == pReport { // the device says what time it is
		s.boots, s.when, s.synced = uint32(boots), uint32(when), time.Now()
		return p, nil
	}
	if authed { // an old answer played back is not an answer
		now := int64(s.when) + int64(time.Since(s.synced)/time.Second)
		if uint32(boots) != s.boots || when < now-150 {
			return pdu{}, errBER
		}
	}
	return p, nil
}

func scopedPDU(b []byte) (pdu, error) {
	b, _, err := want(b, tSeq)
	if err != nil {
		return pdu{}, err
	}
	if _, b, err = want(b, tOctets); err != nil {
		return pdu{}, err
	}
	if _, b, err = want(b, tOctets); err != nil {
		return pdu{}, err
	}
	return decodePDU(b)
}

// discover asks the device for its engine, binds the keys to it and learns its clock.
func (s *Client) discover(ctx context.Context) error {
	s.id++
	id := int64(s.id)
	body := encodePDU(pGet, id, 0, 0, nil)
	err := s.exchange(ctx, func() ([]byte, error) { return s.v3(id, 0, 0, body, false) }, func(msg []byte) (bool, error) {
		_, err := s.open(msg, id, false)
		return err == nil, err
	})
	if err != nil {
		return err
	}
	s.authKey = passwordKey(s.auth.hash, s.cred.AuthPassword, s.engine)
	if s.cred.PrivPassword != "" {
		s.privKey = passwordKey(s.auth.hash, s.cred.PrivPassword, s.engine)
	}
	return nil
}

const notInTime = "1.3.6.1.6.3.15.1.1.2.0"

func reason(p pdu) string {
	if len(p.vars) == 0 {
		return ""
	}
	return p.vars[0].OID.String()
}

// reportError is only about what the device says. An unauthenticated report cannot do more than end this poll.
func reportError(p pdu) error {
	if strings.HasPrefix(reason(p), "1.3.6.1.6.3.15.1.1.") {
		return errDenied
	}
	return fmt.Errorf("the device answered with a report (%s)", reason(p))
}

// Get reads single objects. Those the device does not have come back with Ok false.
func (s *Client) Get(ctx context.Context, oids ...OID) (map[string]Value, error) {
	out := map[string]Value{}
	for len(oids) > 0 {
		n := min(len(oids), 10)
		p, err := s.request(ctx, pGet, 0, 0, oids[:n])
		if err != nil {
			return nil, err
		}
		if p.status == 0 {
			for _, v := range p.vars {
				out[v.OID.String()] = v.Value
			}
		}
		oids = oids[n:]
	}
	return out, nil
}

// Row is one entry of a table column: what follows the column in its identifier, and the value.
type Row struct {
	Index OID
	Value Value
}

// Walk reads one column of a table, up to limit rows.
func (s *Client) Walk(ctx context.Context, column OID, limit int) ([]Row, error) {
	var out []Row
	at := column
	for len(out) < limit {
		p, err := s.request(ctx, pBulk, 0, s.bulk, []OID{at})
		if err != nil {
			return out, err
		}
		if p.status == 1 && s.bulk > 1 { // too big to answer
			s.bulk /= 2
			continue
		}
		if p.status != 0 || len(p.vars) == 0 {
			return out, nil
		}
		for _, v := range p.vars {
			index, ok := v.OID.Under(column)
			if v.end || !ok {
				return out, nil
			}
			if !at.less(v.OID) {
				return out, errors.New("the device repeats itself")
			}
			at = v.OID
			if v.Value.Ok() {
				out = append(out, Row{index, v.Value})
			}
			if len(out) >= limit {
				return out, nil
			}
		}
	}
	return out, nil
}
