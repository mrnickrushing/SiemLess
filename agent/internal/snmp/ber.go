// Package snmp reads values over SNMP: v2c, and v3 with authentication (SHA-1 or SHA-256) and AES-128 privacy.
//
// It can only read. There is no code here that builds a SET request. What devices answer is untrusted: lengths are
// checked, nesting is fixed, and walks are bounded.
package snmp

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var errBER = errors.New("the answer is malformed")

const (
	tInt     = 0x02
	tOctets  = 0x04
	tNull    = 0x05
	tOID     = 0x06
	tSeq     = 0x30
	tIP      = 0x40
	tCounter = 0x41
	tGauge   = 0x42
	tTicks   = 0x43
	tC64     = 0x46
	tNoObj   = 0x80
	tNoInst  = 0x81
	tEnd     = 0x82
	pGetNext = 0xa1
	pReply   = 0xa2
	pGet     = 0xa0
	pBulk    = 0xa5
	pReport  = 0xa8
)

func tlv(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n+4)
	out = append(out, tag)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func integer(v int64) []byte {
	b := []byte{byte(v)}
	for v > 127 || v < -128 {
		v >>= 8
		b = append([]byte{byte(v)}, b...)
	}
	return tlv(tInt, b)
}

// next splits one element off b.
func next(b []byte) (tag byte, val, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errBER
	}
	tag, n, b := b[0], int(b[1]), b[2:]
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < k {
			return 0, nil, nil, errBER
		}
		n = 0
		for _, c := range b[:k] {
			n = n<<8 | int(c)
		}
		b = b[k:]
	}
	if n > len(b) {
		return 0, nil, nil, errBER
	}
	return tag, b[:n], b[n:], nil
}

func want(b []byte, tag byte) (val, rest []byte, err error) {
	t, val, rest, err := next(b)
	if err == nil && t != tag {
		err = errBER
	}
	return val, rest, err
}

func toInt(b []byte) (int64, error) {
	if len(b) == 0 || len(b) > 8 {
		return 0, errBER
	}
	v := int64(int8(b[0]))
	for _, c := range b[1:] {
		v = v<<8 | int64(c)
	}
	return v, nil
}

func wantInt(b []byte) (int64, []byte, error) {
	val, rest, err := want(b, tInt)
	if err != nil {
		return 0, nil, err
	}
	v, err := toInt(val)
	return v, rest, err
}

func toUint(b []byte) (uint64, error) {
	if len(b) == 9 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 || len(b) > 8 {
		return 0, errBER
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v, nil
}

// OID is an object identifier.
type OID []uint32

// Parse reads a dotted identifier from this program, not from the network.
func Parse(s string) OID {
	var o OID
	for _, p := range strings.Split(s, ".") {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			panic("bad oid " + s)
		}
		o = append(o, uint32(v))
	}
	return o
}

func (o OID) String() string {
	p := make([]string, len(o))
	for i, v := range o {
		p[i] = strconv.FormatUint(uint64(v), 10)
	}
	return strings.Join(p, ".")
}

// Under says whether o is below p, and gives what follows.
func (o OID) Under(p OID) (OID, bool) {
	if len(o) <= len(p) {
		return nil, false
	}
	for i := range p {
		if o[i] != p[i] {
			return nil, false
		}
	}
	return o[len(p):], true
}

func (o OID) less(p OID) bool {
	for i := 0; i < len(o) && i < len(p); i++ {
		if o[i] != p[i] {
			return o[i] < p[i]
		}
	}
	return len(o) < len(p)
}

func encodeOID(o OID) []byte {
	out := []byte{byte(o[0]*40 + o[1])}
	for _, v := range o[2:] {
		var b []byte
		for first := true; first || v > 0; first = false {
			c := byte(v & 0x7f)
			if len(b) > 0 {
				c |= 0x80
			}
			b = append([]byte{c}, b...)
			v >>= 7
		}
		out = append(out, b...)
	}
	return tlv(tOID, out)
}

func decodeOID(b []byte) (OID, error) {
	if len(b) == 0 || len(b) > 512 {
		return nil, errBER
	}
	o := OID{uint32(b[0] / 40), uint32(b[0] % 40)}
	if b[0] >= 80 {
		o = OID{2, uint32(b[0] - 80)}
	}
	var v uint64
	open := false
	for _, c := range b[1:] {
		v = v<<7 | uint64(c&0x7f)
		if v > 0xffffffff {
			return nil, errBER
		}
		if open = c&0x80 != 0; !open {
			if len(o) >= 128 {
				return nil, errBER
			}
			o = append(o, uint32(v))
			v = 0
		}
	}
	if open {
		return nil, errBER
	}
	return o, nil
}

// Value is one answer. Missing objects have Kind 0.
type Value struct {
	Kind  byte
	Num   uint64
	Int   int64
	Bytes []byte
	OID   OID
}

func (v Value) Ok() bool { return v.Kind != 0 }

// Number is the value of any numeric type; negative integers count as missing.
func (v Value) Number() (uint64, bool) {
	switch v.Kind {
	case tInt:
		return uint64(max(v.Int, 0)), v.Int >= 0
	case tCounter, tGauge, tTicks, tC64:
		return v.Num, true
	}
	return 0, false
}

func decodeValue(tag byte, b []byte) (Value, error) {
	v, err := Value{Kind: tag}, error(nil)
	switch tag {
	case tInt:
		v.Int, err = toInt(b)
	case tCounter, tGauge, tTicks, tC64:
		v.Num, err = toUint(b)
	case tOctets, tIP:
		v.Bytes = append([]byte{}, b...)
	case tOID:
		v.OID, err = decodeOID(b)
	default: // null, noSuchObject, noSuchInstance, endOfMibView, or something unknown
		v.Kind = 0
	}
	return v, err
}

// VarBind is one object and its value.
type VarBind struct {
	OID   OID
	Value Value
	end   bool
}

type pdu struct {
	kind        byte
	id          int64
	status      int64
	index       int64
	vars        []VarBind
	contextless bool
}

func encodePDU(kind byte, id int64, a, b int64, oids []OID) []byte {
	var list []byte
	for _, o := range oids {
		list = append(list, tlv(tSeq, encodeOID(o), tlv(tNull))...)
	}
	return tlv(kind, integer(id), integer(a), integer(b), tlv(tSeq, list))
}

func decodePDU(b []byte) (p pdu, err error) {
	var body []byte
	if p.kind, body, _, err = next(b); err != nil {
		return
	}
	if p.kind != pReply && p.kind != pReport {
		return p, fmt.Errorf("unexpected answer type %#x", p.kind)
	}
	if p.id, body, err = wantInt(body); err != nil {
		return
	}
	if p.status, body, err = wantInt(body); err != nil {
		return
	}
	if p.index, body, err = wantInt(body); err != nil {
		return
	}
	list, _, err := want(body, tSeq)
	if err != nil {
		return p, err
	}
	for len(list) > 0 {
		var item, oid, val []byte
		var tag byte
		if item, list, err = want(list, tSeq); err != nil {
			return p, err
		}
		if oid, item, err = want(item, tOID); err != nil {
			return p, err
		}
		if tag, val, _, err = next(item); err != nil {
			return p, err
		}
		vb := VarBind{end: tag == tEnd}
		if vb.OID, err = decodeOID(oid); err != nil {
			return p, err
		}
		if vb.Value, err = decodeValue(tag, val); err != nil {
			return p, err
		}
		if len(p.vars) >= 256 {
			return p, errBER
		}
		p.vars = append(p.vars, vb)
	}
	return p, nil
}
