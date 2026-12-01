package flow

import (
	"net/netip"
	"sort"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

const (
	maxKeys  = 50000 // conversations per exporter and report; what is beyond is only counted per device
	maxRows  = 150   // conversations in a report
	maxPlain = 500   // devices in a report
)

// Row is what one device exchanged: with whom (if the local config allows telling) and over which service.
// Without a port it is the rest of that device's traffic.
type Row struct {
	Device string `json:"device"`
	Peer   string `json:"peer,omitempty"`
	Proto  uint8  `json:"proto"`
	Port   uint16 `json:"port"`
	In     uint64 `json:"in"`
	Out    uint64 `json:"out"`
}

// Report is what one exporter counted in a few minutes.
type Report struct {
	Exporter string `json:"exporter"`
	Format   string `json:"format"`
	Sampled  bool   `json:"sampled"`
	Packets  uint64 `json:"packets"`
	Bad      uint64 `json:"bad"`      // packets that made no sense
	In       uint64 `json:"in"`       // from elsewhere to the networks
	Out      uint64 `json:"out"`      // from the networks to elsewhere
	Internal uint64 `json:"internal"` // between devices of the networks
	V6       uint64 `json:"v6"`       // IPv6, not told apart
	Other    uint64 `json:"other"`    // between addresses outside the networks
	Rows     []Row  `json:"rows"`
}

type class uint8

const (
	inward class = iota
	outward
	internal
	v6
	other
)

// conv is one direction of a conversation. Addresses of the networks are the ones behind NAT. The far port is not part of
// it, since NAT changes it on the way through the router.
type conv struct {
	src, dst netip.Addr
	proto    uint8
	port     uint16
	class    class
}

type key struct {
	device, peer netip.Addr
	proto        uint8
	port         uint16
}

// way counts what was seen of a conversation. A router that counts packets both coming in and going out reports each
// twice, so the larger of both is right. This holds for one conversation only: of two, one may be seen just coming in and
// the other just going out.
type way struct{ ingress, egress uint64 }

func (w *way) add(r Record) {
	if r.Egress {
		w.egress += r.Bytes
	} else {
		w.ingress += r.Bytes
	}
}

func (w way) total() uint64 { return max(w.ingress, w.egress) }

// Sum adds up the records of one exporter.
type Sum struct {
	allow netscan.Allow
	peers bool

	convs        map[conv]*way
	packets, bad uint64
}

func NewSum(allow netscan.Allow, peers bool) *Sum {
	return &Sum{allow: allow, peers: peers, convs: map[conv]*way{}}
}

// service is the port that says what a conversation is about: usually the lower one.
func service(r Record) uint16 {
	if r.SrcPort == 0 || (r.DstPort != 0 && r.DstPort < r.SrcPort) {
		return r.DstPort
	}
	return r.SrcPort
}

func (s *Sum) Add(r Record) {
	if r.Bytes == 0 {
		return
	}
	c := conv{src: r.Src, dst: r.Dst, proto: r.Proto, port: service(r), class: v6}
	if !r.Src.Is6() {
		local := func(a, nat netip.Addr) (netip.Addr, bool) {
			if s.allow.Contains(a) {
				return a, true
			}
			if nat.IsValid() && s.allow.Contains(nat) {
				return nat, true
			}
			return a, false
		}
		var from, to bool
		c.src, from = local(r.Src, r.NATSrc)
		c.dst, to = local(r.Dst, r.NATDst)
		switch {
		case from && to:
			c.class = internal
		case from:
			c.class = outward
		case to:
			c.class = inward
		default:
			c.class = other
		}
	}
	s.at(c).add(r)
}

func (s *Sum) at(c conv) *way {
	if w := s.convs[c]; w != nil {
		return w
	}
	if len(s.convs) >= maxKeys { // only whose it is, then not even that
		rest := conv{class: c.class}
		switch c.class {
		case inward:
			rest.dst = c.dst
		case outward:
			rest.src = c.src
		case internal:
			rest.src, rest.dst = c.src, c.dst
		}
		if s.convs[rest] == nil && len(s.convs) >= maxKeys+2*maxPlain {
			rest = conv{class: c.class}
		}
		if w := s.convs[rest]; w != nil {
			return w
		}
		c = rest
	}
	w := &way{}
	s.convs[c] = w
	return w
}

// Flush returns what was added up and starts over.
func (s *Sum) Flush(exporter string, d *Decoder) Report {
	r := Report{Exporter: exporter, Format: d.Format, Sampled: d.Sampled, Packets: s.packets, Bad: s.bad, Rows: []Row{}}
	sums := map[key]*Row{}
	row := func(device, peer netip.Addr, c conv) *Row {
		k := key{device: device, proto: c.proto, port: c.port}
		if s.peers && (c.proto != 0 || c.port != 0) {
			k.peer = peer
		}
		if sums[k] == nil {
			sums[k] = &Row{Device: k.device.String(), Proto: k.proto, Port: k.port}
			if k.peer.IsValid() {
				sums[k].Peer = k.peer.String()
			}
		}
		return sums[k]
	}
	for c, w := range s.convs {
		n := w.total()
		switch c.class {
		case inward:
			r.In += n
		case outward:
			r.Out += n
		case internal:
			r.Internal += n
		case v6:
			r.V6 += n
		default:
			r.Other += n
		}
		if (c.class == outward || c.class == internal) && c.src.IsValid() {
			row(c.src, c.dst, c).Out += n
		}
		if (c.class == inward || c.class == internal) && c.dst.IsValid() {
			row(c.dst, c.src, c).In += n
		}
	}
	rest := map[netip.Addr]*Row{}
	var rows []Row
	for k, x := range sums {
		if k.proto == 0 && k.port == 0 && x.Peer == "" {
			rest[k.device] = x
			continue
		}
		rows = append(rows, *x)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if x, y := a.In+a.Out, b.In+b.Out; x != y {
			return x > y
		}
		return a.Device+a.Peer < b.Device+b.Peer || a.Device+a.Peer == b.Device+b.Peer && int(a.Proto)<<16+int(a.Port) < int(b.Proto)<<16+int(b.Port)
	})
	for i, row := range rows {
		if i < maxRows {
			r.Rows = append(r.Rows, row)
			continue
		}
		ip := netip.MustParseAddr(row.Device)
		if rest[ip] == nil {
			rest[ip] = &Row{Device: row.Device}
		}
		rest[ip].In += row.In
		rest[ip].Out += row.Out
	}
	var plain []Row
	for _, row := range rest {
		plain = append(plain, *row)
	}
	sort.Slice(plain, func(i, j int) bool {
		if x, y := plain[i].In+plain[i].Out, plain[j].In+plain[j].Out; x != y {
			return x > y
		}
		return plain[i].Device < plain[j].Device
	})
	r.Rows = append(r.Rows, plain[:min(len(plain), maxPlain)]...)
	*s = *NewSum(s.allow, s.peers)
	d.Sampled = false
	return r
}
