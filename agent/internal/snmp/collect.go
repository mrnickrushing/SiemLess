package snmp

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxPorts      = 256
	maxNeighbours = 128
	maxLearned    = 2000
)

// Port is one network interface of a device.
type Port struct {
	Index   int      `json:"index"`
	Name    string   `json:"name"`
	Alias   string   `json:"alias,omitempty"`
	Type    int      `json:"type"`
	MAC     string   `json:"mac,omitempty"`
	Enabled bool     `json:"enabled"`
	Up      bool     `json:"up"`
	Speed   uint64   `json:"speed"` // bits per second, 0 when the device does not say
	InBps   *float64 `json:"in_bps,omitempty"`
	OutBps  *float64 `json:"out_bps,omitempty"`
	Errors  *uint64  `json:"errors,omitempty"` // in and out, since the last poll

	in, out, errs uint64
	wide          bool // 64-bit counters
	counted       bool
}

// Neighbour is what a device says is connected to one of its ports.
type Neighbour struct {
	Port       int    `json:"port"` // index of the local port
	Protocol   string `json:"protocol"`
	Name       string `json:"name,omitempty"`
	MAC        string `json:"mac,omitempty"`
	IP         string `json:"ip,omitempty"`
	RemotePort string `json:"remote_port,omitempty"`
	Descr      string `json:"descr,omitempty"`
}

// Learned is a hardware address a switch has seen on a port.
type Learned struct {
	Port int    `json:"port"`
	MAC  string `json:"mac"`
}

// Health is what one device says about itself.
type Health struct {
	Name     string   `json:"name,omitempty"`
	Descr    string   `json:"descr,omitempty"`
	ObjectID string   `json:"object_id,omitempty"`
	Services int64    `json:"services"`
	Uptime   uint64   `json:"uptime"` // seconds
	Model    string   `json:"model,omitempty"`
	Firmware string   `json:"firmware,omitempty"`
	Serial   string   `json:"serial,omitempty"`
	CPU      *float64 `json:"cpu,omitempty"` // percent
	MemUsed  *uint64  `json:"mem_used,omitempty"`
	MemTotal *uint64  `json:"mem_total,omitempty"`
	Ports    []Port   `json:"ports"`

	// The map is read less often; Mapped says whether this report has it.
	Mapped     bool        `json:"mapped"`
	Neighbours []Neighbour `json:"neighbours"`
	Learned    []Learned   `json:"learned"`
}

var (
	oDescr    = Parse("1.3.6.1.2.1.1.1.0")
	oObjectID = Parse("1.3.6.1.2.1.1.2.0")
	oUpTime   = Parse("1.3.6.1.2.1.1.3.0")
	oName     = Parse("1.3.6.1.2.1.1.5.0")
	oServices = Parse("1.3.6.1.2.1.1.7.0")
	oHostUp   = Parse("1.3.6.1.2.1.25.1.1.0")
	oIdle     = Parse("1.3.6.1.4.1.2021.11.11.0")
	oMemTotal = Parse("1.3.6.1.4.1.2021.4.5.0")
	oMemAvail = Parse("1.3.6.1.4.1.2021.4.6.0")
	oMemBuf   = Parse("1.3.6.1.4.1.2021.4.14.0")
	oMemCache = Parse("1.3.6.1.4.1.2021.4.15.0")
	oMikrotik = Parse("1.3.6.1.4.1.14988.1.1.4.4.0")
	oFortinet = Parse("1.3.6.1.4.1.12356.101.4.1.1.0")
	oPaloAlto = Parse("1.3.6.1.4.1.25461.2.1.2.1.1.0")

	ifTable  = Parse("1.3.6.1.2.1.2.2.1")
	ifXTable = Parse("1.3.6.1.2.1.31.1.1.1")
	cpuLoad  = Parse("1.3.6.1.2.1.25.3.3.1.2")
	storage  = Parse("1.3.6.1.2.1.25.2.3.1")
	entity   = Parse("1.3.6.1.2.1.47.1.1.1.1")
	ciscoCPU = Parse("1.3.6.1.4.1.9.9.109.1.1.1.1.7")
	ciscoMem = Parse("1.3.6.1.4.1.9.9.48.1.1.1")
	lldpLoc  = Parse("1.0.8802.1.1.2.1.3.7.1")
	lldpRem  = Parse("1.0.8802.1.1.2.1.4.1.1")
	lldpMan  = Parse("1.0.8802.1.1.2.1.4.2.1.3")
	cdp      = Parse("1.3.6.1.4.1.9.9.23.1.2.1.1")
	basePort = Parse("1.3.6.1.2.1.17.1.4.1.2")
	fdb      = Parse("1.3.6.1.2.1.17.4.3.1.2")
	qfdb     = Parse("1.3.6.1.2.1.17.7.1.2.2.1.2")
)

const ramType = "1.3.6.1.2.1.25.2.1.2"

func col(table OID, n uint32) OID { return append(append(OID{}, table...), n) }

// text makes a string from the network safe to pass on.
func text(b []byte, limit int) string {
	s := strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, string(b))
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit])
	}
	return s
}

func mac(b []byte) string {
	if len(b) != 6 || (b[0]|b[1]|b[2]|b[3]|b[4]|b[5]) == 0 {
		return ""
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func macOf(o OID) string {
	if len(o) != 6 {
		return ""
	}
	b := make([]byte, 6)
	for i, v := range o {
		if v > 255 {
			return ""
		}
		b[i] = byte(v)
	}
	return mac(b)
}

// column reads a table column by its one-number index. A column the device does not have is empty, but no answer at all
// is an error: half a device must not look like a device with half its ports.
func (s *Client) column(ctx context.Context, c OID) (map[int]Value, error) {
	rows, err := s.Walk(ctx, c, maxPorts)
	out := map[int]Value{}
	for _, r := range rows {
		if len(r.Index) == 1 {
			out[int(r.Index[0])] = r.Value
		}
	}
	return out, err
}

// Collect reads everything that is shown. last is the previous result, for rates; seconds is how long ago that was.
func (s *Client) Collect(ctx context.Context, last *Health, seconds float64, mapped bool) (*Health, error) {
	v, err := s.Get(ctx, oDescr, oObjectID, oUpTime, oName, oServices, oHostUp)
	if err != nil {
		return nil, err
	}
	get := func(o OID) Value { return v[o.String()] }
	h := &Health{Name: text(get(oName).Bytes, 255), Descr: text(get(oDescr).Bytes, 500), ObjectID: get(oObjectID).OID.String(),
		Services: get(oServices).Int, Ports: []Port{}, Neighbours: []Neighbour{}, Learned: []Learned{}}
	up, _ := get(oUpTime).Number()
	if host, ok := get(oHostUp).Number(); ok && host > 0 { // since the device started, rather than its SNMP service
		up = host
	}
	h.Uptime = up / 100
	if err := s.load(ctx, h); err != nil {
		return nil, err
	}
	if err := s.identity(ctx, h); err != nil {
		return nil, err
	}
	if err := s.ports(ctx, h); err != nil {
		return nil, err
	}
	rates(h, last, seconds)
	if mapped {
		if err := s.neighbours(ctx, h); err != nil {
			return nil, err
		}
		if err := s.learned(ctx, h); err != nil {
			return nil, err
		}
		h.Mapped = true
	}
	return h, nil
}

func (s *Client) load(ctx context.Context, h *Health) error {
	v, err := s.Get(ctx, oIdle, oMemTotal, oMemAvail, oMemBuf, oMemCache)
	if err != nil {
		return err
	}
	num := func(o OID) (uint64, bool) { return v[o.String()].Number() }
	percent := func(p float64) { p = min(max(p, 0), 100); h.CPU = &p }
	if idle, ok := num(oIdle); ok && idle <= 100 {
		percent(100 - float64(idle))
	}
	for _, c := range []OID{cpuLoad, ciscoCPU} {
		if h.CPU != nil {
			break
		}
		rows, err := s.Walk(ctx, c, maxPorts)
		if err != nil {
			return err
		}
		sum, n := 0.0, 0.0
		for _, r := range rows {
			if x, ok := r.Value.Number(); ok && x <= 100 {
				sum, n = sum+float64(x), n+1
			}
		}
		if n > 0 {
			percent(sum / n)
		}
	}
	memory := func(used, total uint64) {
		if total > 0 && used <= total {
			h.MemUsed, h.MemTotal = &used, &total
		}
	}
	if total, ok := num(oMemTotal); ok && total < 1<<50 {
		avail, ok := num(oMemAvail)
		buf, _ := num(oMemBuf)
		cache, _ := num(oMemCache)
		if free := avail + buf + cache; ok && free <= total {
			memory((total-free)*1024, total*1024)
		}
	}
	if h.MemTotal != nil {
		return nil
	}
	types, err := s.column(ctx, col(storage, 2))
	if err != nil {
		return err
	}
	for i, t := range types {
		if t.OID.String() != ramType {
			continue
		}
		idx := uint32(i)
		unit, size, used := col(col(storage, 4), idx), col(col(storage, 5), idx), col(col(storage, 6), idx)
		v, err := s.Get(ctx, unit, size, used)
		if err != nil {
			return err
		}
		u, _ := v[unit.String()].Number()
		a, _ := v[size.String()].Number()
		b, ok := v[used.String()].Number()
		if ok && u > 0 && u < 1<<24 && a < 1<<32 && b < 1<<32 {
			memory(b*u, a*u)
		}
		return nil
	}
	used, free := col(col(ciscoMem, 5), 1), col(col(ciscoMem, 6), 1)
	if v, err = s.Get(ctx, used, free); err != nil {
		return err
	}
	u, ok := v[used.String()].Number()
	f, ok2 := v[free.String()].Number()
	if ok && ok2 && u < 1<<50 && f < 1<<50 {
		memory(u, u+f)
	}
	return nil
}

func (s *Client) identity(ctx context.Context, h *Health) error {
	v, err := s.Get(ctx, oMikrotik, oFortinet, oPaloAlto)
	if err != nil {
		return err
	}
	for _, o := range []OID{oMikrotik, oFortinet, oPaloAlto} {
		if h.Firmware == "" {
			h.Firmware = text(v[o.String()].Bytes, 100)
		}
	}
	class, err := s.column(ctx, col(entity, 5))
	if err != nil {
		return err
	}
	at := -1
	for i, c := range class {
		if c.Int == 3 && (at < 0 || i < at) { // the first chassis
			at = i
		}
	}
	if at < 0 {
		return nil
	}
	idx := uint32(at)
	fw, sw, serial, model := col(col(entity, 9), idx), col(col(entity, 10), idx), col(col(entity, 11), idx), col(col(entity, 13), idx)
	if v, err = s.Get(ctx, fw, sw, serial, model); err != nil {
		return err
	}
	h.Model, h.Serial = text(v[model.String()].Bytes, 100), text(v[serial.String()].Bytes, 100)
	for _, o := range []OID{sw, fw} {
		if h.Firmware == "" {
			h.Firmware = text(v[o.String()].Bytes, 100)
		}
	}
	return nil
}

func (s *Client) ports(ctx context.Context, h *Health) error {
	cols := map[string]OID{"descr": col(ifTable, 2), "type": col(ifTable, 3), "speed": col(ifTable, 5), "mac": col(ifTable, 6),
		"admin": col(ifTable, 7), "oper": col(ifTable, 8), "in": col(ifTable, 10), "ierr": col(ifTable, 14), "out": col(ifTable, 16),
		"oerr": col(ifTable, 20), "name": col(ifXTable, 1), "hin": col(ifXTable, 6), "hout": col(ifXTable, 10),
		"high": col(ifXTable, 15), "alias": col(ifXTable, 18)}
	t := map[string]map[int]Value{}
	for k, c := range cols {
		m, err := s.column(ctx, c)
		if err != nil {
			return err
		}
		t[k] = m
	}
	for i := range t["descr"] {
		if k, _ := t["type"][i].Number(); k == 24 || k == 1 && strings.HasPrefix(string(t["descr"][i].Bytes), "Null") {
			continue // the device talking to itself: no port anybody can plug something into
		}
		num := func(k string) uint64 { n, _ := t[k][i].Number(); return n }
		p := Port{Index: i, Name: text(t["name"][i].Bytes, 100), Alias: text(t["alias"][i].Bytes, 100), Type: int(min(num("type"), 9999)),
			MAC: mac(t["mac"][i].Bytes), Enabled: num("admin") == 1, Up: num("oper") == 1, Speed: num("high") * 1e6}
		if p.Name == "" {
			p.Name = text(t["descr"][i].Bytes, 100)
		}
		if num("high") > 1e7 { // ten terabits: nonsense
			p.Speed = 0
		}
		if p.Speed == 0 && num("speed") < 1<<32-1 {
			p.Speed = num("speed")
		}
		in, ok1 := t["hin"][i].Number()
		out, ok2 := t["hout"][i].Number()
		if p.wide = ok1 && ok2; !p.wide {
			in, ok1 = t["in"][i].Number()
			out, ok2 = t["out"][i].Number()
		}
		p.in, p.out, p.counted = in, out, ok1 && ok2
		p.errs = num("ierr") + num("oerr")
		h.Ports = append(h.Ports, p)
	}
	sortPorts(h.Ports)
	return nil
}

func sortPorts(p []Port) {
	for i := 1; i < len(p); i++ {
		for j := i; j > 0 && p[j].Index < p[j-1].Index; j-- {
			p[j], p[j-1] = p[j-1], p[j]
		}
	}
}

// rates turns counters into traffic since the last poll. A counter that went backwards gives none: the device restarted,
// or a 32-bit counter wrapped, and one cannot tell how often.
func rates(h, last *Health, seconds float64) {
	if last == nil || seconds < 1 || h.Uptime < last.Uptime {
		return
	}
	before := map[int]Port{}
	for _, p := range last.Ports {
		before[p.Index] = p
	}
	for i := range h.Ports {
		p := &h.Ports[i]
		b, ok := before[p.Index]
		if !ok || b.Name != p.Name || b.wide != p.wide || !b.counted || !p.counted {
			continue
		}
		rate := func(now, then uint64) *float64 {
			if now < then {
				return nil
			}
			r := float64(now-then) * 8 / seconds
			if p.Speed > 0 && r > float64(p.Speed)*1.5 { // more than the port can carry: a counter was reset
				return nil
			}
			return &r
		}
		p.InBps, p.OutBps = rate(p.in, b.in), rate(p.out, b.out)
		if p.errs >= b.errs {
			e := p.errs - b.errs
			p.Errors = &e
		}
	}
}

func (s *Client) neighbours(ctx context.Context, h *Health) error {
	byName := map[string]int{}
	for _, p := range h.Ports {
		byName[p.Name] = p.Index
	}
	rem := map[string]*Neighbour{}
	var order []string
	local := map[string]uint32{}
	get := func(o OID) *Neighbour { // time mark, local port, number
		if len(o) != 3 {
			return nil
		}
		k := o.String()
		n := rem[k]
		if n == nil && len(rem) < maxNeighbours {
			n = &Neighbour{Protocol: "lldp"}
			rem[k], local[k] = n, o[1]
			order = append(order, k)
		}
		return n
	}
	kinds := map[string]uint64{}
	for _, c := range []uint32{4, 5, 6, 7, 8, 9, 10} {
		rows, err := s.Walk(ctx, col(lldpRem, c), maxNeighbours)
		if err != nil {
			return err
		}
		for _, r := range rows {
			n := get(r.Index)
			if n == nil {
				continue
			}
			k := fmt.Sprint(r.Index.String(), "/", c)
			switch c {
			case 4, 6:
				kinds[k], _ = r.Value.Number()
			case 5:
				if kinds[fmt.Sprint(r.Index.String(), "/", 4)] == 4 {
					n.MAC = mac(r.Value.Bytes)
				}
			case 7:
				if kind := kinds[fmt.Sprint(r.Index.String(), "/", 6)]; kind == 3 {
					n.RemotePort = mac(r.Value.Bytes)
				} else if kind != 4 {
					n.RemotePort = text(r.Value.Bytes, 100)
				}
			case 8:
				if d := text(r.Value.Bytes, 100); d != "" {
					n.RemotePort = d
				}
			case 9:
				n.Name = text(r.Value.Bytes, 255)
			case 10:
				n.Descr = text(r.Value.Bytes, 255)
			}
		}
	}
	if len(rem) > 0 {
		rows, err := s.Walk(ctx, lldpMan, maxNeighbours)
		if err != nil {
			return err
		}
		for _, r := range rows { // …, address type 1 (IPv4), length 4, address
			if len(r.Index) == 9 && r.Index[3] == 1 && r.Index[4] == 4 {
				if n := rem[r.Index[:3].String()]; n != nil && n.IP == "" {
					n.IP = ipOf(r.Index[5:])
				}
			}
		}
		// LLDP numbers ports its own way; what they are called leads to the interface.
		to := map[uint32]int{}
		for _, c := range []uint32{4, 3} {
			rows, err := s.Walk(ctx, col(lldpLoc, c), maxPorts)
			if err != nil {
				return err
			}
			for _, r := range rows {
				if i, ok := byName[text(r.Value.Bytes, 100)]; ok && len(r.Index) == 1 {
					to[r.Index[0]] = i
				}
			}
		}
		for _, k := range order {
			n, port := rem[k], local[k]
			if i, ok := to[port]; ok {
				n.Port = i
			} else {
				n.Port = int(port)
			}
			h.Neighbours = append(h.Neighbours, *n)
		}
	}
	near := map[string]*Neighbour{}
	order = nil
	for _, c := range []uint32{4, 6, 7, 8} {
		rows, err := s.Walk(ctx, col(cdp, c), maxNeighbours)
		if err != nil {
			return err
		}
		for _, r := range rows { // interface, number
			if len(r.Index) != 2 {
				continue
			}
			k := r.Index.String()
			n := near[k]
			if n == nil {
				if len(near) >= maxNeighbours {
					continue
				}
				n = &Neighbour{Protocol: "cdp", Port: int(r.Index[0])}
				near[k] = n
				order = append(order, k)
			}
			switch c {
			case 4:
				if len(r.Value.Bytes) == 4 {
					n.IP = netip.AddrFrom4([4]byte(r.Value.Bytes)).String()
				}
			case 6:
				n.Name = text(r.Value.Bytes, 255)
			case 7:
				n.RemotePort = text(r.Value.Bytes, 100)
			case 8:
				n.Descr = text(r.Value.Bytes, 255)
			}
		}
	}
	for _, k := range order {
		if len(h.Neighbours) < maxNeighbours {
			h.Neighbours = append(h.Neighbours, *near[k])
		}
	}
	return nil
}

func ipOf(o OID) string {
	var b [4]byte
	for i := range b {
		if o[i] > 255 {
			return ""
		}
		b[i] = byte(o[i])
	}
	return netip.AddrFrom4(b).String()
}

func (s *Client) learned(ctx context.Context, h *Health) error {
	bridge, err := s.column(ctx, basePort)
	if err != nil {
		return err
	}
	own := map[string]bool{"": true}
	for _, p := range h.Ports {
		own[p.MAC] = true
	}
	for _, table := range []struct {
		o    OID
		skip int
	}{{qfdb, 1}, {fdb, 0}} {
		rows, err := s.Walk(ctx, table.o, maxLearned)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if len(r.Index) != 6+table.skip {
				continue
			}
			port, _ := r.Value.Number()
			i, ok := bridge[int(min(port, 1<<30))].Number()
			if m := macOf(r.Index[table.skip:]); ok && !own[m] && i > 0 && i < 1<<31 {
				own[m] = true
				h.Learned = append(h.Learned, Learned{int(i), m})
			}
		}
		if len(h.Learned) > 0 {
			return nil
		}
	}
	return nil
}
