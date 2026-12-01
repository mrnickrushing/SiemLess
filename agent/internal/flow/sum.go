package flow

import (
	"net/netip"
	"sort"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

const (
	maxKeys  = 20000 // per exporter and report; what is beyond is only counted per device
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

type key struct {
	device, peer netip.Addr
	proto        uint8
	port         uint16
}

// way counts one direction. A router that counts packets both coming in and going out reports each twice, and one that
// watches only its outside line reports downloads as coming in and uploads as going out. The larger of both is right for each.
type way struct{ ingress, egress uint64 }

func (w *way) add(r Record) {
	if r.Egress {
		w.egress += r.Bytes
	} else {
		w.ingress += r.Bytes
	}
}

func (w way) total() uint64 { return max(w.ingress, w.egress) }

type both struct{ in, out way }

// Sum adds up the records of one exporter.
type Sum struct {
	allow netscan.Allow
	peers bool

	keys              map[key]*both
	in, out, internal way
	v6, other         way
	packets, bad      uint64
}

func NewSum(allow netscan.Allow, peers bool) *Sum {
	return &Sum{allow: allow, peers: peers, keys: map[key]*both{}}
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
	if r.Src.Is6() {
		s.v6.add(r)
		return
	}
	local := func(a, nat netip.Addr) (netip.Addr, bool) {
		if s.allow.Contains(a) {
			return a, true
		}
		return nat, nat.IsValid() && s.allow.Contains(nat)
	}
	src, from := local(r.Src, r.NATSrc)
	dst, to := local(r.Dst, r.NATDst)
	port := service(r)
	peer := func(inside bool, dev, outside netip.Addr) netip.Addr {
		if !s.peers {
			return netip.Addr{}
		}
		if inside {
			return dev
		}
		return outside
	}
	if from {
		k := s.at(key{src, peer(to, dst, r.Dst), r.Proto, port})
		k.out.add(r)
	}
	if to {
		k := s.at(key{dst, peer(from, src, r.Src), r.Proto, port})
		k.in.add(r)
	}
	switch {
	case from && to:
		s.internal.add(r)
	case from:
		s.out.add(r)
	case to:
		s.in.add(r)
	default:
		s.other.add(r)
	}
}

func (s *Sum) at(k key) *both {
	if b := s.keys[k]; b != nil {
		return b
	}
	if len(s.keys) >= maxKeys {
		k = key{device: k.device}
		if b := s.keys[k]; b != nil {
			return b
		}
		if len(s.keys) >= maxKeys+maxPlain {
			return &both{} // beyond anything reasonable: only in the totals
		}
	}
	b := &both{}
	s.keys[k] = b
	return b
}

// Flush returns what was added up and starts over.
func (s *Sum) Flush(exporter string, d *Decoder) Report {
	r := Report{Exporter: exporter, Format: d.Format, Sampled: d.Sampled, Packets: s.packets, Bad: s.bad, In: s.in.total(),
		Out: s.out.total(), Internal: s.internal.total(), V6: s.v6.total(), Other: s.other.total(), Rows: []Row{}}
	rest := map[netip.Addr]*Row{}
	var rows []Row
	for k, b := range s.keys {
		row := Row{Device: k.device.String(), Proto: k.proto, Port: k.port, In: b.in.total(), Out: b.out.total()}
		if k.peer.IsValid() {
			row.Peer = k.peer.String()
		}
		if k.proto == 0 && k.port == 0 && row.Peer == "" {
			rest[k.device] = &row
			continue
		}
		rows = append(rows, row)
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
