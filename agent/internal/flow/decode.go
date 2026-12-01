// Package flow receives traffic summaries (NetFlow v5 and v9, IPFIX, sFlow v5) from the routers and switches listed in
// the agent's own configuration, and adds them up by device and service. It never sees what was sent, only how much.
package flow

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	maxTemplates = 256 // per exporter
	maxFields    = 128
	maxSamplers  = 64
	maxRate      = 1 << 20
	maxBytes     = 1 << 50
)

var errShort = errors.New("flow: malformed packet")

// Record is one direction of one conversation, as an exporter counted it.
type Record struct {
	Src, Dst         netip.Addr
	NATSrc, NATDst   netip.Addr // what the router turned them into
	SrcPort, DstPort uint16
	Proto            uint8
	Bytes            uint64
	Egress           bool // counted on its way out, so it may have been counted on its way in as well
}

type field struct {
	id, length int
	reverse    bool
	enterprise bool
}

type template struct {
	fields  []field
	scope   int // of these, how many say what the options are about; -1 for a template of flows
	minimum int
}

type domain struct {
	id       uint32
	ipfix    bool
	template uint16
}

// Decoder remembers what one exporter said about the format of its records.
type Decoder struct {
	templates map[domain]template
	rates     map[domain]map[uint64]uint64 // sampler -> one in how many packets is counted
	Sampling  uint64                       // from the local config; overrides what the exporter says
	Sampled   bool
	Format    string
}

func NewDecoder(sampling uint64) *Decoder {
	return &Decoder{templates: map[domain]template{}, rates: map[domain]map[uint64]uint64{}, Sampling: sampling}
}

// Decode returns the records in a packet. What it cannot read it leaves out.
func (d *Decoder) Decode(b []byte) ([]Record, error) {
	if len(b) < 4 {
		return nil, errShort
	}
	switch version := binary.BigEndian.Uint16(b); version {
	case 5:
		return d.v5(b)
	case 9:
		return d.v9(b)
	case 10:
		return d.ipfix(b)
	case 0:
		if binary.BigEndian.Uint16(b[2:]) == 5 {
			return d.sflow(b)
		}
	}
	return nil, errors.New("flow: not NetFlow v5 or v9, IPFIX or sFlow v5")
}

func (d *Decoder) scale(n, rate uint64) uint64 {
	if d.Sampling > 0 {
		rate = d.Sampling
	}
	if rate > maxRate {
		rate = 1
	}
	if rate > 1 {
		d.Sampled = true
		if n > maxBytes/rate {
			return 0
		}
		n *= rate
	}
	if n > maxBytes {
		return 0 // nonsense
	}
	return n
}

func (d *Decoder) v5(b []byte) ([]Record, error) {
	const head, size = 24, 48
	if len(b) < head {
		return nil, errShort
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n > 30 || len(b) < head+n*size {
		return nil, errShort
	}
	d.Format = "NetFlow v5"
	rate := uint64(binary.BigEndian.Uint16(b[22:]) & 0x3fff)
	out := make([]Record, 0, n)
	for i := 0; i < n; i++ {
		r := b[head+i*size:]
		out = append(out, Record{Src: ip4(r[0:4]), Dst: ip4(r[4:8]), Bytes: d.scale(uint64(binary.BigEndian.Uint32(r[20:])), rate),
			SrcPort: binary.BigEndian.Uint16(r[32:]), DstPort: binary.BigEndian.Uint16(r[34:]), Proto: r[38]})
	}
	return out, nil
}

func (d *Decoder) v9(b []byte) ([]Record, error) {
	if len(b) < 20 {
		return nil, errShort
	}
	d.Format = "NetFlow v9"
	return d.sets(b[20:], domain{id: binary.BigEndian.Uint32(b[16:])}, 0, 1)
}

func (d *Decoder) ipfix(b []byte) ([]Record, error) {
	if len(b) < 16 {
		return nil, errShort
	}
	n := int(binary.BigEndian.Uint16(b[2:]))
	if n < 16 || n > len(b) {
		return nil, errShort
	}
	d.Format = "IPFIX"
	return d.sets(b[16:n], domain{id: binary.BigEndian.Uint32(b[12:]), ipfix: true}, 2, 3)
}

func (d *Decoder) sets(b []byte, dom domain, templates, options uint16) ([]Record, error) {
	var out []Record
	for len(b) >= 4 {
		id, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if n < 4 || n > len(b) {
			return out, errShort
		}
		body := b[4:n]
		b = b[n:]
		switch {
		case id == templates:
			d.learn(body, dom, false)
		case id == options:
			d.learn(body, dom, true)
		case id >= 256:
			dom.template = id
			if t, ok := d.templates[dom]; ok {
				out = append(out, d.data(body, dom, t)...)
			}
		}
	}
	return out, nil
}

func (d *Decoder) learn(b []byte, dom domain, options bool) {
	for len(b) >= 4 {
		dom.template = binary.BigEndian.Uint16(b)
		if dom.template < 256 {
			return // padding
		}
		count, scope, head := int(binary.BigEndian.Uint16(b[2:])), -1, 4
		if options {
			if len(b) < 6 {
				return
			}
			if scope, head = int(binary.BigEndian.Uint16(b[4:])), 6; !dom.ipfix { // NetFlow v9 counts bytes: scope, then options
				opts := scope
				scope = count / 4
				count = scope + opts/4
			}
		}
		b = b[head:]
		if count == 0 { // withdrawn
			delete(d.templates, dom)
			continue
		}
		if count > maxFields || scope > count {
			return
		}
		t := template{scope: scope}
		for i := 0; i < count; i++ {
			if len(b) < 4 {
				return
			}
			f := field{id: int(binary.BigEndian.Uint16(b)), length: int(binary.BigEndian.Uint16(b[2:]))}
			b = b[4:]
			if dom.ipfix && f.id&0x8000 != 0 {
				if len(b) < 4 {
					return
				}
				f.id &= 0x7fff
				f.enterprise, f.reverse = true, binary.BigEndian.Uint32(b) == 29305
				b = b[4:]
			}
			if f.length == 0xffff && dom.ipfix {
				t.minimum++
			} else {
				t.minimum += f.length
			}
			t.fields = append(t.fields, f)
		}
		if t.minimum == 0 {
			continue
		}
		if _, known := d.templates[dom]; known || len(d.templates) < maxTemplates {
			d.templates[dom] = t
		}
	}
}

func (d *Decoder) data(b []byte, dom domain, t template) []Record {
	var out []Record
	for len(b) >= t.minimum {
		var r Record
		var rate, sampler, interval, space, octets, outOctets, initiator, reverse uint64
		v6 := false
		for i, f := range t.fields {
			n := f.length
			if n == 0xffff && dom.ipfix {
				if len(b) < 1 {
					return out
				}
				n, b = int(b[0]), b[1:]
				if n == 255 {
					if len(b) < 2 {
						return out
					}
					n, b = int(binary.BigEndian.Uint16(b)), b[2:]
				}
			}
			if n > len(b) {
				return out
			}
			v := b[:n]
			b = b[n:]
			if f.enterprise {
				if f.reverse && f.id == 1 {
					reverse = number(v)
				}
				continue
			}
			if t.scope >= 0 && i < t.scope && !dom.ipfix {
				continue // v9 numbers its scopes differently
			}
			switch f.id {
			case 1:
				octets = number(v)
			case 23:
				outOctets = number(v)
			case 231:
				initiator = number(v)
			case 232:
				reverse = number(v)
			case 4:
				r.Proto = uint8(number(v))
			case 7:
				r.SrcPort = uint16(number(v))
			case 11:
				r.DstPort = uint16(number(v))
			case 8:
				r.Src = ip4(v)
			case 12:
				r.Dst = ip4(v)
			case 27, 28:
				v6 = v6 || !zero(v)
			case 225:
				r.NATSrc = ip4(v)
			case 226:
				r.NATDst = ip4(v)
			case 61:
				r.Egress = number(v) == 1
			case 48, 302:
				sampler = number(v)
			case 34, 50:
				rate = number(v)
			case 305:
				interval = number(v)
			case 306:
				space = number(v)
			}
		}
		if interval > 0 {
			rate = (interval + min(space, maxRate)) / interval
		}
		who := domain{id: dom.id, ipfix: dom.ipfix}
		if t.scope >= 0 { // options: only how it samples is of interest
			m := d.rates[who]
			if rate > 0 && rate <= maxRate && (m != nil || len(d.rates) < maxSamplers) {
				if m == nil {
					m = map[uint64]uint64{}
					d.rates[who] = m
				}
				if _, known := m[sampler]; known || len(m) < maxSamplers {
					m[sampler] = rate
				}
			}
			continue
		}
		if rate == 0 {
			m := d.rates[who]
			if rate = m[sampler]; rate == 0 && len(m) == 1 {
				for _, only := range m {
					rate = only
				}
			}
		}
		n := octets
		if n == 0 {
			n = initiator
		}
		if n == 0 && outOctets > 0 {
			n, r.Egress = outOctets, true
		}
		if v6 && !r.Src.IsValid() {
			r.Src, r.Dst = netip.IPv6Unspecified(), netip.IPv6Unspecified()
		}
		if !r.Src.IsValid() || !r.Dst.IsValid() {
			continue
		}
		r.Bytes = d.scale(n, rate)
		out = append(out, r)
		if reverse > 0 {
			back := Record{Src: r.Dst, Dst: r.Src, NATSrc: r.NATDst, NATDst: r.NATSrc, SrcPort: r.DstPort, DstPort: r.SrcPort,
				Proto: r.Proto, Egress: r.Egress, Bytes: d.scale(reverse, rate)}
			out = append(out, back)
		}
	}
	return out
}

func ip4(b []byte) netip.Addr {
	if len(b) != 4 || zero(b) {
		return netip.Addr{}
	}
	return netip.AddrFrom4([4]byte(b))
}

func zero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func number(b []byte) uint64 {
	if len(b) > 8 {
		return 0
	}
	var n uint64
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	return n
}

// reader takes 32-bit words off an sFlow packet. Reading past the end gives zeros and sets bad.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) word() uint32 {
	if len(r.b) < 4 {
		r.bad, r.b = true, nil
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *reader) take(n uint32) []byte {
	padded := (uint64(n) + 3) &^ 3
	if padded > uint64(len(r.b)) {
		r.bad, r.b = true, nil
		return nil
	}
	v := r.b[:n]
	r.b = r.b[padded:]
	return v
}

func (d *Decoder) sflow(b []byte) ([]Record, error) {
	r := &reader{b: b[4:]}
	switch r.word() { // the agent's address
	case 1:
		r.take(4)
	case 2:
		r.take(16)
	default:
		return nil, errShort
	}
	r.word() // sub agent
	r.word() // sequence
	r.word() // uptime
	n := r.word()
	d.Format = "sFlow"
	var out []Record
	for i := uint32(0); i < n && !r.bad && len(r.b) > 0; i++ {
		kind := r.word()
		s := &reader{b: r.take(r.word())}
		if kind != 1 && kind != 3 { // counters, or another vendor's
			continue
		}
		s.word() // sequence
		var source, input, output uint32
		if kind == 1 {
			source = s.word() & 0xffffff
		} else {
			s.word()
			source = s.word()
		}
		rate := uint64(s.word())
		s.word() // pool
		s.word() // drops
		if kind == 1 {
			input, output = s.word(), s.word()
		} else {
			s.word()
			input = s.word()
			s.word()
			output = s.word()
		}
		for j, records := uint32(0), s.word(); j < records && !s.bad && len(s.b) > 0; j++ {
			what := s.word()
			h := &reader{b: s.take(s.word())}
			if what != 1 {
				continue
			}
			proto, length := h.word(), h.word()
			h.word() // stripped
			rec, ok := packet(h.take(h.word()), proto)
			if h.bad || !ok {
				continue
			}
			rec.Bytes = d.scale(uint64(length), rate)
			rec.Egress = source == output && source != input
			out = append(out, rec)
		}
	}
	if r.bad {
		return out, errShort
	}
	return out, nil
}

// packet reads the addresses and ports at the start of a sampled packet.
func packet(b []byte, proto uint32) (Record, bool) {
	var r Record
	switch proto {
	case 1: // Ethernet
		if len(b) < 14 {
			return r, false
		}
		kind := binary.BigEndian.Uint16(b[12:])
		b = b[14:]
		for tags := 0; (kind == 0x8100 || kind == 0x88a8) && tags < 3; tags++ {
			if len(b) < 4 {
				return r, false
			}
			kind = binary.BigEndian.Uint16(b[2:])
			b = b[4:]
		}
		if kind == 0x86dd {
			r.Src, r.Dst = netip.IPv6Unspecified(), netip.IPv6Unspecified()
			return r, true
		}
		if kind != 0x0800 {
			return r, false
		}
	case 11: // IPv4
	default:
		return r, false
	}
	if len(b) < 20 || b[0]>>4 != 4 {
		return r, false
	}
	head := int(b[0]&15) * 4
	r.Proto, r.Src, r.Dst = b[9], ip4(b[12:16]), ip4(b[16:20])
	first := binary.BigEndian.Uint16(b[6:])&0x1fff == 0
	if (r.Proto == 6 || r.Proto == 17) && first && head >= 20 && len(b) >= head+4 {
		r.SrcPort, r.DstPort = binary.BigEndian.Uint16(b[head:]), binary.BigEndian.Uint16(b[head+2:])
	}
	return r, r.Src.IsValid() && r.Dst.IsValid()
}
