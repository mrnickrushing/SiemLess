package netscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Fact is one thing a device said about itself to anybody who asks. The labels Name, Maker, Model, System, Version, Serial
// and MAC are the ones that get summed up. The same ones are used by the app's own scanner (mobile/modules/lan-scan).
type Fact struct {
	Section string `json:"section"`
	Label   string `json:"label"`
	Value   string `json:"value"`
}

const (
	maxFacts  = 400
	maxBody   = 128 << 10
	inspectIn = 10 * time.Minute
	// Every port of a device that answers on none of them takes 65,535 / portWorkers * connTimeout, about three minutes.
	portWorkers = 256
	portsIn     = 5 * time.Minute
	askIn       = 8 * time.Minute // what is known by then is the answer
)

// InspectPorts are what is tried, unless every port is.
var InspectPorts = []int{21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 161, 389, 443, 445, 515, 548, 554, 587, 631, 636, 873,
	902, 993, 995, 1080, 1400, 1433, 1521, 1723, 1883, 1900, 2000, 2049, 2222, 2323, 2375, 2376, 3000, 3128, 3306, 3389, 3689, 4000, 4443,
	4567, 5000, 5001, 5009, 5060, 5061, 5222, 5357, 5432, 5555, 5601, 5672, 5900, 5901, 5985, 5986, 6053, 6379, 6443, 7000, 7001, 7070,
	7100, 7547, 7676, 8000, 8001, 8002, 8006, 8008, 8009, 8060, 8080, 8081, 8086, 8088, 8089, 8096, 8123, 8181, 8200, 8443, 8554, 8834,
	8883, 8888, 8899, 9000, 9090, 9091, 9100, 9200, 9443, 9999, 10000, 10001, 10443, 11211, 16992, 27017, 32400, 32469, 34567, 37777,
	49152, 49153, 51827, 55443, 62078}

// Services where an unexpected line can print or switch something. They are only opened.
var quietPorts = map[int]bool{102: true, 502: true, 515: true, 2000: true, 9100: true, 20000: true, 44818: true, 47808: true}
var tlsPorts = map[int]bool{443: true, 636: true, 993: true, 995: true, 4443: true, 5001: true, 5061: true, 5986: true, 6443: true, 8006: true,
	8443: true, 8834: true, 8883: true, 9443: true, 10443: true}
var webPages = map[int][]string{80: {"/api/config", "/shelly"}, 443: {"/api/config"}, 1400: {"/xml/device_description.xml"}, 7000: {"/info"},
	8001: {"/api/v2/"}, 8008: {"/setup/eureka_info"}, 8060: {"/query/device-info"}, 8096: {"/System/Info/Public"}, 32400: {"/identity"}}

func tidy(s string, limit int) string {
	var b strings.Builder
	space, n := false, 0
	for _, r := range strings.ToValidUTF8(s, "") {
		if n >= limit {
			break
		}
		if !unicode.IsPrint(r) || r == ' ' {
			space = n > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space, n = false, n+1
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

type facts struct {
	list []Fact
	seen map[Fact]bool
}

func (f *facts) add(section, label, value string) {
	x := Fact{tidy(section, 60), tidy(label, 60), tidy(value, 300)}
	if x.Label == "" || x.Value == "" || f.seen[x] || len(f.list) >= maxFacts {
		return
	}
	if f.seen == nil {
		f.seen = map[Fact]bool{}
	}
	f.seen[x] = true
	f.list = append(f.list, x)
}

// asker talks to one device. Before every packet it is asked whether that still is the device it is meant to be.
type asker struct {
	ip  netip.Addr
	may func() error
	ctx context.Context
}

type askedConn struct {
	net.Conn
	may func() error
}

func (c *askedConn) Write(b []byte) (int, error) {
	if err := c.may(); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

func (a *asker) dial(network string, port int, d time.Duration) (net.Conn, error) {
	if err := a.may(); err != nil {
		return nil, err
	}
	if network == "tcp" && quietPorts[port] { // a device may name one of them as the place of its description
		return nil, errors.New("nothing is sent to that port")
	}
	c, err := (&net.Dialer{Timeout: d}).DialContext(a.ctx, network, netip.AddrPortFrom(a.ip, uint16(port)).String())
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(d))
	return &askedConn{c, a.may}, nil
}

// udp asks a question, twice if nobody answers. The socket is connected, so only answers from the device count.
func (a *asker) udp(port int, q []byte, wait time.Duration, all bool) (out [][]byte) {
	c, err := a.dial("udp", port, wait)
	if err != nil {
		return nil
	}
	defer c.Close()
	for i := 0; i < 2 && len(out) == 0; i++ {
		if _, err := c.Write(q); err != nil {
			return out
		}
		_ = c.SetReadDeadline(time.Now().Add(wait))
		for len(out) < 20 {
			b := make([]byte, 9000)
			n, err := c.Read(b)
			if err != nil {
				break
			}
			if out = append(out, b[:n]); !all {
				return out
			}
		}
		if i == 0 {
			_ = c.SetDeadline(time.Now().Add(2 * wait))
		}
	}
	return out
}

// Inspect reads everything a device of an allowed network tells anybody who asks. No passwords are tried.
func Inspect(ctx context.Context, allow Allow, home *Home, target string, every bool) (map[string]any, error) {
	ip, err := allow.Address(target)
	if err != nil {
		return nil, err
	}
	if err := home.OK(ip); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, inspectIn)
	defer cancel()
	ctx, stop := home.While(ctx, ip)
	defer stop()
	out, err := inspect(ctx, ip, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return home.OK(ip)
	}, every)
	if err != nil {
		return nil, err
	}
	if err := home.OK(ip); err != nil { // moved meanwhile: some of it may be about another device
		return nil, err
	}
	if mac := neighbours(ctx)[ip.String()]; mac != "" {
		out["mac"] = mac
	}
	return out, nil
}

func inspect(ctx context.Context, ip netip.Addr, may func() error, every bool) (map[string]any, error) {
	a, f := &asker{ip, may, ctx}, &facts{}
	list := InspectPorts
	if every {
		list = make([]int, 65535)
		for i := range list {
			list[i] = i + 1
		}
	}
	open, found, started := []int{}, make(chan int, len(list)), time.Now()
	scan, cancel := context.WithTimeout(ctx, portsIn)
	defer cancel()
	eachOf(scan, portWorkers, list, func(p int) {
		if may() != nil {
			return
		}
		if ok, _, _ := connect(scan, ip, p, connTimeout); ok {
			found <- p
		}
	})
	close(found)
	if scan.Err() != nil && ctx.Err() == nil {
		f.add("Ports", "Note", "The time ran out before every port was tried")
	}
	for p := range found {
		open = append(open, p)
	}
	sort.Ints(open)
	if name := reverse(ctx, ip.String()); name != "" {
		f.add("DNS", "Name", name)
	}
	a.mdns(f)
	for _, r := range a.udp(137, nbQuery, 800*time.Millisecond, false) {
		nbFacts(f, r)
	}
	a.ssdp(f)
	for _, r := range a.udp(161, snmpQuery, 800*time.Millisecond, false) {
		snmpFacts(f, r)
	}
	for _, p := range open[:min(len(open), 60)] {
		if err := may(); err != nil {
			return nil, err
		}
		if time.Since(started) > askIn {
			f.add("Ports", "Note", "The time ran out before every open port was asked")
			break
		}
		a.port(f, p)
	}
	if err := may(); err != nil {
		return nil, err
	}
	if len(f.list) == 0 {
		f.list = []Fact{}
	}
	return map[string]any{"address": ip.String(), "ports": open[:min(len(open), 1000)], "facts": f.list, "every": every}, nil
}

// ---- web

func (a *asker) client() *http.Client {
	return &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10, Proxy: nil,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, // it is read, not trusted
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				ap, err := netip.ParseAddrPort(addr)
				if err != nil || ap.Addr() != a.ip {
					return nil, errors.New("another address")
				}
				return a.dial("tcp", int(ap.Port()), 4*time.Second)
			}}}
}

func (a *asker) get(scheme string, port int, path string) (*http.Response, []byte) {
	req, err := http.NewRequestWithContext(a.ctx, "GET", scheme+"://"+net.JoinHostPort(a.ip.String(), strconv.Itoa(port))+path, nil)
	if err != nil {
		return nil, nil
	}
	req.Header.Set("User-Agent", "SiemLess")
	c := a.client()
	r, err := c.Do(req)
	if err != nil {
		return nil, nil
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
	return r, b
}

var title = regexp.MustCompile(`(?is)<title[^>]{0,200}>(.{0,300}?)</title`)
var entity = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'", "&apos;", "'", "&nbsp;", " ", "&amp;", "&")

func (a *asker) web(f *facts, s, scheme string, port int) bool {
	r, b := a.get(scheme, port, "/")
	if r == nil {
		return false
	}
	f.add(s, "Answer", r.Proto+" "+r.Status)
	for _, h := range [][2]string{{"Server", "Software"}, {"X-Powered-By", "Powered by"}, {"Www-Authenticate", "Asks for a password"}, {"Location", "Sends on to"}} {
		f.add(s, h[1], r.Header.Get(h[0]))
	}
	if m := title.FindSubmatch(b); m != nil {
		f.add(s, "Title", entity.Replace(string(m[1])))
	}
	for _, path := range webPages[port] {
		if r, b := a.get(scheme, port, path); r != nil && r.StatusCode == 200 {
			jsonFacts(f, s, b)
			xmlFacts(f, s, string(b))
		}
	}
	return true
}

var xmlTags = [][2]string{{"friendlyName", "Name"}, {"user-device-name", "Name"}, {"manufacturer", "Maker"}, {"vendor-name", "Maker"}, {"modelName", "Model"},
	{"model-name", "Model"}, {"modelNumber", "Model number"}, {"modelDescription", "Description"}, {"serialNumber", "Serial"}, {"serial-number", "Serial"},
	{"UDN", "Identifier"}, {"deviceType", "Type"}, {"softwareVersion", "Version"}, {"software-version", "Version"}, {"hardwareVersion", "Hardware version"},
	{"MACAddress", "MAC"}, {"wifi-mac", "MAC"}, {"roomName", "Room"}, {"network-name", "Wi-Fi"}, {"uptime", "Seconds running"}, {"displayName", "Product"}}

func xmlFacts(f *facts, s, doc string) {
	for _, t := range xmlTags {
		if _, rest, ok := strings.Cut(doc, "<"+t[0]+">"); ok {
			if v, _, ok := strings.Cut(rest, "</"+t[0]+">"); ok && len(v) < 2000 {
				f.add(s, t[1], entity.Replace(v))
			}
		}
	}
}

var jsonKeys = [][2]string{{"name", "Name"}, {"friendlyName", "Name"}, {"ssid", "Wi-Fi"}, {"build_version", "Version"}, {"model", "Model"}, {"model_name", "Model"},
	{"modelName", "Model"}, {"manufacturer", "Maker"}, {"mac_address", "MAC"}, {"macAddress", "MAC"}, {"mac", "MAC"}, {"bridgeid", "Identifier"}, {"swversion", "Version"},
	{"apiversion", "API version"}, {"uptime", "Seconds running"}, {"locale", "Language"}, {"timezone", "Time zone"}, {"modelid", "Model"}, {"version", "Version"},
	{"Version", "Version"}, {"ServerName", "Name"}, {"fw", "Version"}, {"type", "Type"}, {"gen", "Generation"}, {"id", "Identifier"}, {"app", "Product"}}

func jsonFacts(f *facts, s string, b []byte) {
	var o map[string]any
	if json.Unmarshal(b, &o) != nil {
		return
	}
	for _, k := range jsonKeys {
		switch v := o[k[0]].(type) {
		case string:
			f.add(s, k[1], v)
		case float64:
			f.add(s, k[1], strconv.FormatFloat(v, 'f', -1, 64))
		}
	}
}

// ---- ports

func (a *asker) port(f *facts, p int) {
	s := "Port " + strconv.Itoa(p)
	switch {
	case quietPorts[p]:
		f.add(s, "Open", "yes")
		return
	case p == 445:
		a.smb(f)
		return
	case p == 554 || p == 8554:
		if b := a.talk(p, "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: SiemLess\r\n\r\n", 2*time.Second); len(b) > 0 {
			for _, l := range strings.Split(string(b), "\n") {
				if k, v, ok := strings.Cut(l, ":"); ok && (strings.EqualFold(k, "Server") || strings.EqualFold(k, "Public")) {
					f.add(s, map[bool]string{true: "Software", false: "Methods"}[strings.EqualFold(k, "Server")], v)
				}
			}
		}
		return
	case p == 53:
		for _, r := range a.udp(53, dnsQuery("version.bind", 16, 3), 800*time.Millisecond, false) {
			for _, x := range dnsRecords(r) {
				if t := txt(x.data); x.kind == 16 && len(t) > 0 {
					f.add(s, "Software", t[0])
				}
			}
		}
		return
	case p == 631:
		a.ipp(f)
	}
	if tlsPorts[p] {
		a.tls(f, s, p)
		if p != 636 && p != 993 && p != 995 && p != 8883 && p != 5061 {
			a.web(f, s, "https", p)
		}
		return
	}
	// Those that speak first say what they are. A web server waits for the question.
	if p != 80 && p != 8080 && p != 8008 && p != 8060 && p != 1400 && p != 631 {
		if b := a.talk(p, "", 900*time.Millisecond); len(b) > 0 {
			f.add(s, "Says", string(b[:min(len(b), 400)]))
			return
		}
	}
	if !a.web(f, s, "http", p) {
		a.tls(f, s, p)
	}
}

// talk sends something, or nothing, and takes the first thing that comes back.
func (a *asker) talk(p int, send string, d time.Duration) []byte {
	c, err := a.dial("tcp", p, d)
	if err != nil {
		return nil
	}
	defer c.Close()
	if send != "" {
		if _, err := io.WriteString(c, send); err != nil {
			return nil
		}
	}
	b := make([]byte, 4096)
	n, _ := c.Read(b)
	return b[:n]
}

func (a *asker) tls(f *facts, s string, p int) {
	c, err := a.dial("tcp", p, 4*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10})
	if t.HandshakeContext(a.ctx) != nil {
		return
	}
	st := t.ConnectionState()
	v := tls.VersionName(st.Version)
	if st.Version < tls.VersionTLS12 {
		v += ", outdated"
	}
	f.add(s, "Encryption", v+", "+tls.CipherSuiteName(st.CipherSuite))
	if len(st.PeerCertificates) == 0 {
		return
	}
	x := st.PeerCertificates[0]
	name := func(cn string, o, ou []string) string {
		return strings.Join(append(append([]string{cn}, o...), ou...), ", ")
	}
	f.add(s, "Issued to", name(x.Subject.CommonName, x.Subject.Organization, x.Subject.OrganizationalUnit))
	f.add(s, "Issued by", name(x.Issuer.CommonName, x.Issuer.Organization, x.Issuer.OrganizationalUnit))
	f.add(s, "Valid from", x.NotBefore.Format(time.DateOnly))
	until := x.NotAfter.Format(time.DateOnly)
	if time.Now().After(x.NotAfter) {
		until += ", expired"
	}
	f.add(s, "Valid until", until)
	if bytes.Equal(x.RawIssuer, x.RawSubject) {
		f.add(s, "Signed by", "itself")
	}
	names := x.DNSNames[:min(len(x.DNSNames), 20)]
	for _, ip := range x.IPAddresses[:min(len(x.IPAddresses), 20)] {
		names = append(names, ip.String())
	}
	f.add(s, "Valid for", strings.Join(names, ", "))
	f.add(s, "Key", x.PublicKeyAlgorithm.String())
	sum := sha256.Sum256(x.Raw)
	f.add(s, "Fingerprint", hex.EncodeToString(sum[:]))
}

// ---- Bonjour, NetBIOS

type record struct {
	name []string
	kind int
	data []byte
	at   int
}

const dnsID = 0x5153

func dnsQuery(name string, kind, class uint16) []byte {
	return dnsAsk(strings.Split(name, "."), kind, class)
}
func dnsAsk(name []string, kind, class uint16) []byte {
	q := []byte{dnsID >> 8, dnsID & 255, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range name {
		l = l[:min(len(l), 63)]
		q = append(append(q, byte(len(l))), l...)
	}
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(append(q, 0), kind), class)
}

func dnsName(p []byte, i int) (out []string, end int) {
	limit, total := i, 0
	for i < len(p) {
		n := int(p[i])
		switch {
		case n == 0:
			if end == 0 {
				end = i + 1
			}
			return out, end
		case n&0xC0 == 0xC0:
			if i+1 >= len(p) {
				return nil, 0
			}
			if end == 0 {
				end = i + 2
			}
			t := (n&0x3F)<<8 | int(p[i+1])
			if t >= limit { // only ever backwards, so it ends
				return nil, 0
			}
			i, limit = t, t
		case n < 64 && i+1+n <= len(p) && total+n < 256:
			out, total = append(out, string(p[i+1:i+1+n])), total+n+1
			i += n + 1
		default:
			return nil, 0
		}
	}
	return nil, 0
}

func dnsRecords(p []byte) (out []record) {
	if len(p) < 12 || p[2]&0x80 == 0 || (binary.BigEndian.Uint16(p) != dnsID && binary.BigEndian.Uint16(p) != 0) {
		return nil
	}
	n := func(i int) int { return int(binary.BigEndian.Uint16(p[i:])) }
	i := 12
	for q := min(n(4), 20); q > 0; q-- {
		_, e := dnsName(p, i)
		if e == 0 {
			return nil
		}
		i = e + 4
	}
	for r := min(n(6)+n(8)+n(10), 200); r > 0; r-- {
		name, e := dnsName(p, i)
		if e == 0 || e+10 > len(p) {
			return out
		}
		l := n(e + 8)
		if e+10+l > len(p) {
			return out
		}
		out = append(out, record{name, n(e), p[e+10 : e+10+l], e + 10})
		i = e + 10 + l
	}
	return out
}

func txt(d []byte) (out []string) {
	for len(d) > 0 && len(out) < 40 {
		n := int(d[0])
		if n+1 > len(d) {
			break
		}
		if n > 0 {
			out = append(out, string(d[1:1+n]))
		}
		d = d[n+1:]
	}
	return out
}

var service = regexp.MustCompile(`^_[A-Za-z0-9-]{1,40}$`)
var txtKeys = map[string]string{"md": "Model", "am": "Model", "model": "Model", "ty": "Model", "usb_MDL": "Model", "usb_MFG": "Maker", "manufacturer": "Maker", "fn": "Name",
	"osxvers": "System", "srcvers": "Version", "fv": "Version", "sv": "Version", "version": "Version", "serialNumber": "Serial", "sn": "Serial", "deviceid": "MAC", "mac": "MAC"}

func (a *asker) mdns(f *facts) {
	types := map[string][]string{}
	for _, r := range a.udp(5353, dnsQuery("_services._dns-sd._udp.local", 12, 1), 900*time.Millisecond, false) {
		for _, x := range dnsRecords(r) {
			if n, _ := dnsName(r, x.at); x.kind == 12 && strings.EqualFold(strings.Join(x.name, "."), "_services._dns-sd._udp.local") && len(n) == 3 && service.MatchString(n[0]) &&
				(n[1] == "_tcp" || n[1] == "_udp") && len(types) < 25 {
				types[n[0]+"."+n[1]] = n
			}
		}
	}
	names := make([]string, 0, len(types))
	for t := range types {
		names = append(names, t)
	}
	sort.Strings(names)
	for _, t := range names {
		f.add("Services", "Bonjour service", t)
		for _, r := range a.udp(5353, dnsAsk(types[t], 12, 1), 600*time.Millisecond, false) {
			a.bonjour(f, r)
			rs, asked := dnsRecords(r), 0
			for _, x := range rs {
				if n, _ := dnsName(r, x.at); x.kind == 12 && len(n) > 3 && asked < 6 {
					asked++
					for _, kind := range []uint16{33, 16} {
						for _, y := range a.udp(5353, dnsAsk(n, kind, 1), 500*time.Millisecond, false) {
							a.bonjour(f, y)
						}
					}
				}
			}
		}
	}
	b := a.ip.As4()
	for _, r := range a.udp(5353, dnsQuery(fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0]), 12, 1), 600*time.Millisecond, false) {
		for _, x := range dnsRecords(r) {
			if n, _ := dnsName(r, x.at); x.kind == 12 && len(n) > 0 {
				f.add("Bonjour", "Name", strings.TrimSuffix(strings.Join(n, "."), ".local"))
			}
		}
	}
}

func (a *asker) bonjour(f *facts, p []byte) {
	for _, x := range dnsRecords(p) {
		s := "Bonjour"
		if len(x.name) > 3 {
			s += " " + x.name[1] + "." + x.name[2]
		}
		switch x.kind {
		case 12:
			if n, _ := dnsName(p, x.at); len(n) > 3 && len(x.name) > 2 && !strings.HasPrefix(n[0], "_") {
				s = "Bonjour " + n[1] + "." + n[2]
				f.add(s, "Service name", n[0])
				if !strings.Contains(n[0], "@") {
					f.add(s, "Name", n[0])
				}
			}
		case 33:
			if n, _ := dnsName(p, x.at+6); len(x.data) > 6 && len(n) > 0 {
				f.add(s, "Port", strconv.Itoa(int(binary.BigEndian.Uint16(x.data[4:]))))
				f.add(s, "Host", strings.Join(n, "."))
			}
		case 16:
			for _, t := range txt(x.data) {
				k, v, ok := strings.Cut(t, "=")
				if !ok {
					v = "yes"
				}
				if l := txtKeys[k]; l != "" {
					k = l
				}
				f.add(s, k, v)
			}
		case 28:
			if ip, ok := netip.AddrFromSlice(x.data); ok && len(x.data) == 16 {
				f.add("Bonjour", "IPv6 address", ip.String())
			}
		}
	}
}

var nbQuery = append(append([]byte{dnsID >> 8, dnsID & 255, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 'C', 'K'}, bytes.Repeat([]byte{'A'}, 30)...), 0, 0, 0x21, 0, 1)

func nbFacts(f *facts, p []byte) {
	for _, r := range dnsRecords(p) {
		d := r.data
		if r.kind != 0x21 || len(d) == 0 || len(d) < 1+18*int(d[0]) {
			continue
		}
		n := int(d[0])
		for i := 0; i < n; i++ {
			e := d[1+18*i:]
			switch group := e[16]&0x80 != 0; {
			case e[15] == 0 && group:
				f.add("Windows name", "Workgroup", string(e[:15]))
			case e[15] == 0:
				f.add("Windows name", "Name", string(e[:15]))
			case e[15] == 0x20:
				f.add("Windows name", "File server", string(e[:15]))
			}
		}
		if m := d[1+18*n:]; len(m) >= 6 && !bytes.Equal(m[:6], make([]byte, 6)) {
			f.add("Windows name", "MAC", net.HardwareAddr(m[:6]).String())
		}
	}
}

// ---- UPnP

func (a *asker) ssdp(f *facts) {
	host := a.ip.String()
	places := map[string]bool{}
	for _, r := range a.udp(1900, []byte("M-SEARCH * HTTP/1.1\r\nHOST: "+host+":1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"), 1800*time.Millisecond, true) {
		for _, l := range strings.Split(string(r), "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(l), ":")
			v = strings.TrimSpace(v)
			switch strings.ToLower(k) {
			case "server":
				f.add("UPnP", "Software", v)
			case "st":
				f.add("UPnP", "Offers", v)
			case "location":
				if u, err := url.Parse(v); err == nil && u.Scheme == "http" && u.Hostname() == host && len(places) < 4 {
					places[u.RequestURI()+" "+u.Port()] = true
				}
			}
		}
	}
	for place := range places {
		path, port, _ := strings.Cut(place, " ")
		n, err := strconv.Atoi(port)
		if port == "" {
			n, err = 80, nil
		}
		if err != nil || n < 1 || n > 65535 || !strings.HasPrefix(path, "/") {
			continue
		}
		if r, b := a.get("http", n, path); r != nil && r.StatusCode == 200 {
			xmlFacts(f, "UPnP", string(b))
		}
	}
}

// ---- SNMPv3: who are you, which needs no name and no password

var snmpQuery = []byte{0x30, 0x3A, 2, 1, 3, 0x30, 0x0F, 2, 2, 0x51, 0x53, 2, 3, 0, 0xFF, 0xE3, 4, 1, 4, 2, 1, 3, 4, 0x10, 0x30, 0x0E, 4, 0, 2, 1, 0, 2, 1, 0, 4, 0, 4, 0, 4, 0,
	0x30, 0x12, 4, 0, 4, 0, 0xA0, 0x0C, 2, 2, 0x51, 0x53, 2, 1, 0, 2, 1, 0, 0x30, 0}

type ber struct {
	tag  byte
	data []byte
}

func berList(b []byte) (out []ber) {
	for len(b) > 1 && len(out) < 100 {
		n, h := int(b[1]), 2
		if n&0x80 != 0 {
			c := n & 0x7F
			if c < 1 || c > 3 || len(b) < 2+c {
				return out
			}
			n = 0
			for _, x := range b[2 : 2+c] {
				n = n<<8 | int(x)
			}
			h += c
		}
		if h+n > len(b) {
			return out
		}
		out = append(out, ber{b[0], b[h : h+n]})
		b = b[h+n:]
	}
	return out
}

func snmpFacts(f *facts, p []byte) {
	top := berList(p)
	if len(top) == 0 {
		return
	}
	m := berList(top[0].data)
	if len(m) < 3 || m[2].tag != 4 {
		return
	}
	o := berList(m[2].data)
	if len(o) == 0 {
		return
	}
	u := berList(o[0].data)
	if len(u) < 3 || len(u[0].data) < 6 {
		return
	}
	e := u[0].data
	f.add("SNMP", "Maker's number", strconv.Itoa(int(binary.BigEndian.Uint32(e)&0x7FFFFFFF)))
	f.add("SNMP", "Engine", hex.EncodeToString(e))
	if e[4] == 3 && len(e) == 11 {
		f.add("SNMP", "MAC", net.HardwareAddr(e[5:]).String())
	} else if e[4] == 4 {
		f.add("SNMP", "Name", string(e[5:]))
	}
	num := func(b []byte) (n int) {
		for _, x := range b[:min(len(b), 7)] {
			n = n<<8 | int(x)
		}
		return n
	}
	f.add("SNMP", "Starts counted", strconv.Itoa(num(u[1].data)))
	t := num(u[2].data)
	f.add("SNMP", "Running since its start", fmt.Sprintf("%d days, %d hours", t/86400, t%86400/3600))
}

// ---- file sharing: the first step of signing in, with nobody's name. The second is never taken.

func smbHeader(cmd, id byte) []byte {
	h := make([]byte, 64)
	copy(h, "\xfeSMB")
	h[4], h[12], h[14], h[24] = 64, cmd, 1, id
	return h
}
func smbFrame(b []byte) []byte { return append([]byte{0, 0, byte(len(b) >> 8), byte(len(b))}, b...) }

func (a *asker) smb(f *facts) {
	c, err := a.dial("tcp", 445, 4*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	ask := func(b []byte) []byte {
		if _, err := c.Write(smbFrame(b)); err != nil {
			return nil
		}
		h := make([]byte, 4)
		if _, err := io.ReadFull(c, h); err != nil {
			return nil
		}
		r := make([]byte, min(int(h[1])<<16|int(h[2])<<8|int(h[3]), maxBody))
		if _, err := io.ReadFull(c, r); err != nil || len(r) < 4 || string(r[:4]) != "\xfeSMB" {
			return nil
		}
		return r
	}
	neg := append(smbHeader(0, 0), 36, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0)
	neg = append(append(append(neg, bytes.Repeat([]byte{'S'}, 16)...), make([]byte, 8)...), 2, 2, 0x10, 2)
	r := ask(neg)
	if len(r) < 70 {
		return
	}
	f.add("File sharing", "Signing", map[bool]string{true: "required", false: "not required"}[r[66]&2 != 0])
	f.add("File sharing", "Version", map[uint16]string{0x202: "SMB 2.0", 0x210: "SMB 2.1"}[binary.LittleEndian.Uint16(r[68:])])
	ntlm := append([]byte("NTLMSSP\x00\x01\x00\x00\x00\x05\x02\x08\xa0"), make([]byte, 16)...)
	spnego := append([]byte("\x60\x40\x06\x06\x2b\x06\x01\x05\x05\x02\xa0\x36\x30\x34\xa0\x0e\x30\x0c\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a\xa2\x22\x04\x20"), ntlm...)
	setup := append(smbHeader(1, 1), 25, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0, byte(len(spnego)), 0)
	smbFacts(f, ask(append(append(setup, make([]byte, 8)...), spnego...)))
}

func smbFacts(f *facts, r []byte) {
	i := bytes.Index(r, []byte("NTLMSSP\x00\x02\x00\x00\x00"))
	if i < 0 || len(r) < i+52 {
		return
	}
	p := r[i:]
	if p[48] > 0 {
		f.add("File sharing", "System", fmt.Sprintf("Windows %d.%d, build %d, or something that acts like it", p[48], p[49], binary.LittleEndian.Uint16(p[50:])))
	}
	n, at := int(binary.LittleEndian.Uint16(p[40:])), int(binary.LittleEndian.Uint32(p[44:]))
	if at < 0 || at > len(p) || n > len(p)-at {
		return
	}
	for p = p[at : at+n]; len(p) >= 4; {
		id, l := binary.LittleEndian.Uint16(p), int(binary.LittleEndian.Uint16(p[2:]))
		if id == 0 || 4+l > len(p) {
			return
		}
		if name := map[uint16]string{1: "Name", 2: "Domain", 3: "Full name", 4: "Domain name", 5: "Forest"}[id]; name != "" {
			var b strings.Builder
			for k := 4; k+1 < 4+l; k += 2 {
				b.WriteRune(rune(binary.LittleEndian.Uint16(p[k:])))
			}
			f.add("File sharing", name, b.String())
		}
		p = p[4+l:]
	}
}

// ---- printers

var ippWanted = map[string]string{"printer-make-and-model": "Model", "printer-name": "Name", "printer-dns-sd-name": "Name", "printer-location": "Place", "printer-info": "Description",
	"printer-firmware-string-version": "Version", "printer-state-reasons": "State", "printer-up-time": "Seconds running", "printer-uuid": "Identifier", "printer-device-id": "Device",
	"marker-names": "Supply", "marker-levels": "Supply level (%)"}

func (a *asker) ipp(f *facts) {
	b := []byte{2, 0, 0, 0x0B, 0, 0, 0, 1, 1}
	for _, x := range []struct {
		t    byte
		k, v string
	}{{0x47, "attributes-charset", "utf-8"}, {0x48, "attributes-natural-language", "en"}, {0x45, "printer-uri", "ipp://" + a.ip.String() + "/ipp/print"}} {
		b = append(append(append(append(b, x.t, 0, byte(len(x.k))), x.k...), 0, byte(len(x.v))), x.v...)
	}
	req, err := http.NewRequestWithContext(a.ctx, "POST", "http://"+net.JoinHostPort(a.ip.String(), "631")+"/ipp/print", bytes.NewReader(append(b, 3)))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/ipp")
	r, err := a.client().Do(req)
	if err != nil {
		return
	}
	defer r.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
	ippFacts(f, out)
}

func ippFacts(f *facts, p []byte) {
	if len(p) < 8 {
		return
	}
	p = p[8:]
	key := ""
	for len(p) > 0 {
		tag := p[0]
		if tag < 0x10 {
			if tag == 3 {
				return
			}
			p = p[1:]
			continue
		}
		if len(p) < 5 {
			return
		}
		kn := int(binary.BigEndian.Uint16(p[1:]))
		if len(p) < 5+kn {
			return
		}
		vn := int(binary.BigEndian.Uint16(p[3+kn:]))
		if len(p) < 5+kn+vn {
			return
		}
		if kn > 0 {
			key = string(p[3 : 3+kn])
		}
		v := p[5+kn : 5+kn+vn]
		if l := ippWanted[key]; l != "" {
			if (tag == 0x21 || tag == 0x23) && vn == 4 {
				f.add("Printer", l, strconv.Itoa(int(int32(binary.BigEndian.Uint32(v)))))
			} else {
				f.add("Printer", l, string(v))
			}
		}
		p = p[5+kn+vn:]
	}
}
