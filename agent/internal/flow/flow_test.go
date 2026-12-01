package flow

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

// Made with scapy, so that this decoder is not only tested against its own idea of the formats.
const (
	v5    = "000500020000000000000000000000000000000000000000c0a801325db8d822000000000000000000000003000005dc0000000000000000c73801bb0002060000000000000000005db8d822c0a8013200000000000000000000004600015f90000000000000000001bbc738000206000000000000000000"
	v5s   = "000500010000000000000000000000000000000000004064c0a801325db8d8220000000000000000000000010000000a0000000000000000c73801bb000206000000000000000000"
	v9t   = "00090001000000006b0e10880000000000000007000000240100000700010004000400010007000200080004000b0002000c0004003d0001"
	v9d   = "00090002000000006b0e108800000000000000070100002800001388119c40c0a8013c0035010101010000001388119c40c0a8013c00350101010101"
	ipfix = "000a00640000000000000000000000090002002c012c000800080004000c000400070002000b0002000400010001000880010008000072790060ffff012c0028c0a80146c0a8010ac35001bd0600000000000002bc000000000001388003736d62000000"
	nat   = "000a007800000000000000000000000900030018012d00030001012e000401310004013200040000012d001000000001000000010000000900020024012e000700080004000c000400e2000400070002000b00020004000100010004012e001c08080404cb007105c0a8015001bbd90311000003e8000000"
	eth   = "ffffffffffffd8c0a642005b81000005080045000078000100004006f679c0a8015ac0a8015bad9c00160000000000000000500220008b07000078787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878787878"
	eth6  = "ffffffffffff00000000000086dd6000000000140640fe800000000000000000000000000001fe80000000000000000000000000000200140050000000000000000050022000927a0000"
)

var lan = mustAllow("192.168.1.0/24")

func mustAllow(n string) netscan.Allow {
	a, err := netscan.ParseAllow([]string{n})
	if err != nil {
		panic(err)
	}
	return a
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func decode(t *testing.T, d *Decoder, packets ...string) []Record {
	t.Helper()
	var out []Record
	for _, p := range packets {
		r, err := d.Decode(unhex(p))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r...)
	}
	return out
}

func report(t *testing.T, peers bool, d *Decoder, packets ...string) Report {
	t.Helper()
	s := NewSum(lan, peers)
	for _, r := range decode(t, d, packets...) {
		s.Add(r)
	}
	return s.Flush("192.168.1.1", d)
}

func same(t *testing.T, got Report, want ...Row) {
	t.Helper()
	if len(got.Rows) != len(want) {
		t.Fatalf("got %+v, want %+v", got.Rows, want)
	}
	for i := range want {
		if got.Rows[i] != want[i] {
			t.Errorf("row %d: got %+v, want %+v", i, got.Rows[i], want[i])
		}
	}
}

func TestNetFlow5(t *testing.T) {
	r := report(t, true, NewDecoder(0), v5)
	same(t, r, Row{"192.168.1.50", "93.184.216.34", 6, 443, 90000, 1500})
	if r.In != 90000 || r.Out != 1500 || r.Internal != 0 || r.Format != "NetFlow v5" || r.Sampled {
		t.Errorf("%+v", r)
	}
}

func TestWhomADeviceTalksToStaysHereUnlessAllowed(t *testing.T) {
	same(t, report(t, false, NewDecoder(0), v5), Row{"192.168.1.50", "", 6, 443, 90000, 1500})
}

func TestSampling(t *testing.T) {
	r := report(t, false, NewDecoder(0), v5s)
	if r.Out != 1000 || !r.Sampled {
		t.Errorf("%+v", r)
	}
	if r := report(t, false, NewDecoder(50), v5s); r.Out != 500 { // the local config knows better
		t.Errorf("%+v", r)
	}
}

func TestNetFlow9NeedsItsTemplateAndDoesNotCountTwice(t *testing.T) {
	d := NewDecoder(0)
	if got := decode(t, d, v9d); len(got) != 0 {
		t.Error("read without a template", got)
	}
	got := decode(t, d, v9t, v9d)
	if len(got) != 2 || got[0].Egress || !got[1].Egress {
		t.Fatalf("%+v", got)
	}
	same(t, report(t, false, NewDecoder(0), v9t, v9d), Row{"192.168.1.60", "", 17, 53, 0, 5000})
}

func TestTemplatesOfAnotherDomainDoNotApply(t *testing.T) {
	b := unhex(v9d)
	b[19] = 8 // source id
	if got := decode(t, func() *Decoder { d := NewDecoder(0); decode(t, d, v9t); return d }(), hex.EncodeToString(b)); len(got) != 0 {
		t.Error(got)
	}
}

func TestIPFIX(t *testing.T) { // both directions in one record, a vendor's field and one of variable length
	r := report(t, true, NewDecoder(0), ipfix)
	same(t, r, Row{"192.168.1.10", "192.168.1.70", 6, 445, 700, 80000}, Row{"192.168.1.70", "192.168.1.10", 6, 445, 80000, 700})
	if r.Internal != 80700 || r.In+r.Out != 0 {
		t.Errorf("%+v", r)
	}
}

func TestAddressTranslationAndASamplingOption(t *testing.T) { // the answer to a device arrives at the router's own address
	r := report(t, false, NewDecoder(0), nat)
	same(t, r, Row{"192.168.1.80", "", 17, 443, 10000, 0})
	if !r.Sampled || r.In != 10000 {
		t.Errorf("%+v", r)
	}
}

func words(v ...uint32) (b []byte) {
	for _, x := range v {
		b = binary.BigEndian.AppendUint32(b, x)
	}
	return b
}

func sflowPacket(header string, length, source, input, output uint32, expanded bool) []byte {
	h := unhex(header)
	rec := append(words(1, length, 4, uint32(len(h))), h...)
	for len(rec)%4 != 0 {
		rec = append(rec, 0)
	}
	rec = append(words(1, uint32(len(rec))), rec...)
	sample, kind := append(words(1, source, 512, 0, 0, input, output, 1), rec...), uint32(1)
	if expanded {
		sample, kind = append(words(1, 0, source, 512, 0, 0, 0, input, 0, output, 1), rec...), 3
	}
	counters := words(2, 8, 0, 0)
	b := append(words(5, 1, 0xc0a80102, 0, 1, 1, 2), counters...)
	return append(append(b, words(kind, uint32(len(sample)))...), sample...)
}

func TestSFlow(t *testing.T) {
	for _, expanded := range []bool{false, true} {
		p := hex.EncodeToString(sflowPacket(eth, 138, 3, 3, 4, expanded)) // counted coming in on port 3
		q := hex.EncodeToString(sflowPacket(eth, 138, 4, 3, 4, expanded)) // and again going out on port 4
		r := report(t, false, NewDecoder(0), p, q)
		const n = 138 * 512
		same(t, r, Row{"192.168.1.90", "", 6, 22, 0, n}, Row{"192.168.1.91", "", 6, 22, n, 0})
		if !r.Sampled || r.Internal != n || r.Format != "sFlow" {
			t.Errorf("%+v", r)
		}
	}
	if r := report(t, false, NewDecoder(0), hex.EncodeToString(sflowPacket(eth6, 74, 3, 3, 4, false))); r.V6 != 74*512 || len(r.Rows) != 0 {
		t.Errorf("%+v", r)
	}
}

func TestOnlyTheOutsideLineIsWatchedInBothDirections(t *testing.T) {
	s, a, b := NewSum(lan, false), netip.MustParseAddr("192.168.1.5"), netip.MustParseAddr("9.9.9.9")
	s.Add(Record{Src: b, Dst: a, SrcPort: 443, DstPort: 5000, Proto: 6, Bytes: 100})
	s.Add(Record{Src: a, Dst: b, SrcPort: 5000, DstPort: 443, Proto: 6, Bytes: 7, Egress: true})
	same(t, s.Flush("x", NewDecoder(0)), Row{"192.168.1.5", "", 6, 443, 100, 7})
}

func TestUnrelatedTrafficIsNotTakenForADuplicate(t *testing.T) {
	for _, peers := range []bool{false, true} {
		ip := netip.MustParseAddr
		s := NewSum(lan, peers)
		add := func(src, dst string, n uint64, egress bool) {
			s.Add(Record{Src: ip(src), Dst: ip(dst), SrcPort: 443, DstPort: 5000, Proto: 6, Bytes: n, Egress: egress})
		}
		add("9.9.9.9", "192.168.1.5", 100, false) // one device seen only coming in, another only going out
		add("9.9.9.9", "192.168.1.6", 100, true)
		add("8.8.8.8", "192.168.1.5", 30, true)  // the same device and service, but somebody else
		add("7.7.7.7", "192.168.1.5", 50, false) // a real duplicate
		add("7.7.7.7", "192.168.1.5", 50, true)
		r := s.Flush("x", NewDecoder(0))
		in := map[string]uint64{}
		for _, row := range r.Rows {
			in[row.Device] += row.In
		}
		if r.In != 280 || in["192.168.1.5"] != 180 || in["192.168.1.6"] != 100 {
			t.Error(peers, r.In, in)
		}
	}
}

func TestWhatIsBeyondTheLimitBelongsToItsDevice(t *testing.T) {
	s, ip := NewSum(lan, true), netip.MustParseAddr
	for i := 0; i < maxKeys; i++ {
		s.Add(Record{Src: ip("192.168.1.9"), Dst: netip.AddrFrom4([4]byte{9, byte(i >> 16), byte(i >> 8), byte(i)}), SrcPort: 5000, DstPort: 443, Proto: 6, Bytes: 1})
	}
	s.Add(Record{Src: ip("8.8.8.8"), Dst: ip("192.168.1.5"), SrcPort: 443, DstPort: 5000, Proto: 6, Bytes: 1e6})
	s.Add(Record{Src: ip("192.168.1.6"), Dst: ip("8.8.8.8"), SrcPort: 5000, DstPort: 443, Proto: 6, Bytes: 2e6})
	s.Add(Record{Src: ip("192.168.1.7"), Dst: ip("192.168.1.8"), SrcPort: 5000, DstPort: 445, Proto: 6, Bytes: 3e6})
	got := map[Row]bool{}
	for _, row := range s.Flush("x", NewDecoder(0)).Rows {
		got[row] = true
	}
	for _, want := range []Row{{"192.168.1.5", "", 0, 0, 1e6, 0}, {"192.168.1.6", "", 0, 0, 0, 2e6}, {"192.168.1.7", "", 0, 0, 0, 3e6}, {"192.168.1.8", "", 0, 0, 3e6, 0}} {
		if !got[want] {
			t.Error("missing", want)
		}
	}
}

func TestIPv6IsCountedOnceToo(t *testing.T) {
	s, ip := NewSum(lan, false), netip.MustParseAddr
	for _, r := range []Record{{Src: ip("2001:db8::1"), Dst: ip("2001:db8::2"), Bytes: 100}, {Src: ip("2001:db8::1"), Dst: ip("2001:db8::2"), Bytes: 100, Egress: true},
		{Src: ip("2001:db8::3"), Dst: ip("2001:db8::2"), Bytes: 40, Egress: true}, {Src: ip("2001:db8::4"), Dst: ip("2001:db8::2"), Bytes: 30}} {
		r.Proto, r.SrcPort, r.DstPort = 6, 443, 5000
		s.Add(r)
	}
	if r := s.Flush("x", NewDecoder(0)); r.V6 != 170 || len(r.Rows) != 0 {
		t.Error(r.V6, r.Rows)
	}
}

func TestTrafficBetweenDevicesBeyondTheLimit(t *testing.T) {
	s, total := NewSum(lan, true), uint64(0)
	for i := 0; i < maxKeys+60000; i++ {
		a, b := netip.AddrFrom4([4]byte{192, 168, 1, byte(i%250 + 1)}), netip.AddrFrom4([4]byte{192, 168, 1, byte(i/250%250 + 1)})
		s.Add(Record{Src: a, Dst: b, SrcPort: 50000, DstPort: uint16(i/62500 + 1), Proto: 6, Bytes: 1})
		total++
	}
	if len(s.convs) > maxKeys+2*maxPlain+5 {
		t.Error(len(s.convs))
	}
	if r := s.Flush("x", NewDecoder(0)); r.Internal != total {
		t.Error(r.Internal, total)
	} else {
		for _, row := range r.Rows {
			if row.Proto == 0 && row.Port == 0 && row.Peer != "" {
				t.Error("a rest with a peer", row)
			}
		}
	}
}

func TestAReportIsBounded(t *testing.T) {
	s, total := NewSum(lan, true), uint64(0)
	for i := 0; i < maxKeys+5000; i++ {
		out := netip.AddrFrom4([4]byte{9, byte(i >> 16), byte(i >> 8), byte(i)})
		in := netip.AddrFrom4([4]byte{192, 168, 1, byte(i%250 + 1)})
		s.Add(Record{Src: in, Dst: out, SrcPort: 50000, DstPort: 443, Proto: 6, Bytes: uint64(i + 1)})
		total += uint64(i + 1)
	}
	if len(s.convs) > maxKeys+2*maxPlain+5 {
		t.Error(len(s.convs))
	}
	r := s.Flush("x", NewDecoder(0))
	sum := uint64(0)
	for _, row := range r.Rows {
		sum += row.Out
	}
	if len(r.Rows) != maxRows+250 || r.Out != total || sum != total {
		t.Error(len(r.Rows), r.Out, sum, total)
	}
	if r := s.Flush("x", NewDecoder(0)); len(r.Rows) != 0 || r.Out != 0 {
		t.Error("not started over", r)
	}
}

func TestAnExporterCannotFillTheMemory(t *testing.T) {
	d := NewDecoder(0)
	for i := 0; i < 5000; i++ {
		b := unhex(v9t)
		binary.BigEndian.PutUint32(b[16:], uint32(i)) // another domain each time
		_, _ = d.Decode(b)
		o := unhex(nat)
		binary.BigEndian.PutUint32(o[12:], uint32(i))
		_, _ = d.Decode(o)
	}
	if len(d.templates) > maxTemplates || len(d.rates) > maxSamplers {
		t.Error(len(d.templates), len(d.rates))
	}
}

func TestNonsenseCountsAsNothing(t *testing.T) {
	d := NewDecoder(0)
	if d.scale(1<<51, 1) != 0 || d.scale(1<<45, 1<<10) != 0 || d.scale(5, 1<<30) != 5 {
		t.Error("scale")
	}
	for _, b := range []string{"", "0005", "0005ffff", v5[:60], "000a0003", strings.Repeat("ff", 100), "0000000500000009"} {
		if r, err := d.Decode(unhex(b)); err == nil || len(r) != 0 {
			t.Error(b, r, err)
		}
	}
}

func TestOnlyListedExportersAreHeard(t *testing.T) {
	c := NewCollector(Config{Listen: []string{"127.0.0.1:1"}, Exporters: []string{"192.168.1.1"}}, lan)
	c.Take(netip.MustParseAddr("192.168.1.2"), unhex(v5))
	if r := c.Flush(); len(r) != 0 || c.strangers.Load() != 1 {
		t.Error("heard a stranger", r)
	}
	c.Paused = func() bool { return true }
	c.Take(netip.MustParseAddr("192.168.1.1"), unhex(v5))
	if r := c.Flush(); len(r) != 0 {
		t.Error("heard while isolated", r)
	}
	c.Paused = func() bool { return false }
	c.Take(netip.MustParseAddr("192.168.1.1"), unhex(v5))
	c.Take(netip.MustParseAddr("192.168.1.1"), []byte("hello world"))
	r := c.Flush()
	if len(r) != 1 || r[0].In != 90000 || r[0].Packets != 2 || r[0].Bad != 1 {
		t.Errorf("%+v", r)
	}
}

func TestListening(t *testing.T) {
	c := NewCollector(Config{Exporters: []string{"192.168.1.1"}}, lan)
	c.exporters[netip.MustParseAddr("127.0.0.1")] = &exporter{NewDecoder(0), NewSum(lan, false)}
	p, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := p.LocalAddr().String()
	p.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Listen(ctx, addr) }()
	conn, err := net.Dial("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		_, _ = conn.Write(unhex(v5))
		time.Sleep(20 * time.Millisecond)
		if r := c.Flush(); len(r) == 1 && r[0].In >= 90000 {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			return
		}
	}
	t.Error("nothing arrived")
	cancel()
}

func TestConfig(t *testing.T) {
	ok := Config{Listen: []string{"192.168.1.5:2055"}, Exporters: []string{"192.168.1.1"}, Sampling: map[string]uint64{"192.168.1.1": 100}}
	if err := ok.Validate(lan); err != nil {
		t.Error(err)
	}
	for why, c := range map[string]Config{
		"one to four":         {Exporters: ok.Exporters},
		"not an address with": {Listen: []string{"2055"}, Exporters: ok.Exporters},
		"exporters":           {Listen: ok.Listen},
		"list of networks":    {Listen: ok.Listen, Exporters: []string{"8.8.8.8"}},
		"twice":               {Listen: ok.Listen, Exporters: []string{"192.168.1.1", "192.168.1.1"}},
		"not an exporter":     {Listen: ok.Listen, Exporters: ok.Exporters, Sampling: map[string]uint64{"192.168.1.9": 1}},
		"one in 1":            {Listen: ok.Listen, Exporters: ok.Exporters, Sampling: map[string]uint64{"192.168.1.1": 0}},
	} {
		if err := c.Validate(lan); err == nil || !strings.Contains(err.Error(), why) {
			t.Error(why, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	for _, s := range []string{v5, v5s, v9t, v9d, ipfix, nat} {
		f.Add(unhex(s), unhex(v9t))
	}
	f.Add(sflowPacket(eth, 138, 3, 3, 4, false), sflowPacket(eth6, 138, 3, 3, 4, true))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		d, s := NewDecoder(0), NewSum(lan, true)
		for _, p := range [][]byte{a, b, a} {
			records, _ := d.Decode(p)
			for _, r := range records {
				s.Add(r)
			}
		}
		if r := s.Flush("x", d); len(r.Rows) > maxRows+maxPlain || len(d.templates) > maxTemplates {
			t.Error(len(r.Rows), len(d.templates))
		}
	})
}
