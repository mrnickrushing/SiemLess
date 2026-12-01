// Package cloudapps recognizes well-known cloud apps by the names computers look up. Only apps from the built-in list leave
// this host, and only as "this app": no addresses, no other names, no times of single lookups.
package cloudapps

import (
	_ "embed"
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
	"github.com/mrnickrushing/siemless/agent/internal/tail"
)

//go:embed catalog.json
var catalog []byte

var byDomain = func() map[string]string {
	var apps []struct {
		ID      string   `json:"id"`
		Domains []string `json:"domains"`
	}
	if err := json.Unmarshal(catalog, &apps); err != nil {
		panic(err)
	}
	out := map[string]string{}
	for _, a := range apps {
		for _, d := range a.Domains {
			out[d] = a.ID
		}
	}
	return out
}()

// Match names the app a looked up name belongs to. The most specific entry counts: assist.zoho.com is not just zoho.com.
func Match(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	for i := 0; i < 12 && name != ""; i++ {
		if id, ok := byDomain[name]; ok {
			return id, true
		}
		_, rest, ok := strings.Cut(name, ".")
		if !ok {
			break
		}
		name = rest
	}
	return "", false
}

var (
	// dnsmasq and Pi-hole: "query[A] slack.com from 192.168.1.5"
	dnsmasq = regexp.MustCompile(`\bquery\[(?:A|AAAA|HTTPS)\] ([^ ]+) from ([0-9.]+)$`)
	// unbound: "info: 192.168.1.5 slack.com. A IN"
	unbound = regexp.MustCompile(`\binfo: ([0-9.]+) ([^ ]+)\. (?:A|AAAA|HTTPS) IN\b`)
	// BIND: "client @0x7f 192.168.1.5#53124 (slack.com): query: slack.com IN A +"
	bind = regexp.MustCompile(`\bclient (?:@0x[0-9a-f]+ )?([0-9.]+)#\d+ \([^)]*\): (?:view [^ ]+: )?query: ([^ ]+) IN (?:A|AAAA|HTTPS)\b`)
)

const maxLine = 4096

// Lookup reads one line of a DNS server's log: who asked for which name. Other lines are not lookups.
func Lookup(line string) (who netip.Addr, name string, ok bool) {
	if len(line) > maxLine {
		return
	}
	var ip string
	if m := dnsmasq.FindStringSubmatch(line); m != nil {
		name, ip = m[1], m[2]
	} else if m := unbound.FindStringSubmatch(line); m != nil {
		ip, name = m[1], m[2]
	} else if m := bind.FindStringSubmatch(line); m != nil {
		ip, name = m[1], m[2]
	} else if strings.HasPrefix(line, "{") { // AdGuard Home
		var q struct{ IP, QH, QT string }
		if json.Unmarshal([]byte(line), &q) != nil || (q.QT != "A" && q.QT != "AAAA" && q.QT != "HTTPS") {
			return
		}
		ip, name = q.IP, q.QH
	}
	who, err := netip.ParseAddr(ip)
	return who, name, err == nil && who.Is4()
}

// Use is an app that a device asked for. Without a device it is this computer.
type Use struct {
	Device string `json:"device,omitempty"`
	App    string `json:"app"`
}

// MaxUses bounds a report.
const MaxUses = 5000

// Seen collects what is to be reported next.
type Seen struct {
	allow netscan.Allow
	mu    sync.Mutex
	uses  map[Use]bool
}

func NewSeen(allow netscan.Allow) *Seen { return &Seen{allow: allow, uses: map[Use]bool{}} }

func (s *Seen) add(u Use) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.uses) < MaxUses {
		s.uses[u] = true
	}
}

// Line takes a line of a DNS server's log. Only devices in the local list of networks count.
func (s *Seen) Line(line string) {
	who, name, ok := Lookup(line)
	if !ok || !s.allow.Contains(who) {
		return
	}
	if id, ok := Match(name); ok {
		s.add(Use{who.String(), id})
	}
}

// Name takes a name that this computer looked up.
func (s *Seen) Name(name string) {
	if id, ok := Match(strings.TrimSpace(name)); ok {
		s.add(Use{"", id})
	}
}

// Take returns what was collected. If it cannot be delivered, hand it back with Return.
func (s *Seen) Take() []Use {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Use, 0, len(s.uses))
	for u := range s.uses {
		out = append(out, u)
	}
	s.uses = map[Use]bool{}
	sort.Slice(out, func(i, j int) bool { return out[i].Device+" "+out[i].App < out[j].Device+" "+out[j].App })
	return out
}

func (s *Seen) Return(uses []Use) {
	for _, u := range uses {
		s.add(u)
	}
}

// Log follows a DNS server's log from where it ends now: what was looked up before is nobody's business.
type Log struct {
	path   string
	offset int64
	known  bool
}

func NewLog(path string) *Log { return &Log{path: path} }

func (l *Log) Read(s *Seen) error {
	if !l.known {
		end, err := tail.End(l.path)
		if err != nil {
			return err
		}
		l.offset, l.known = end, true
		return nil
	}
	for i := 0; i < 16; i++ { // at most 64 MB at a time
		lines, next, err := tail.ReadNew(l.path, l.offset)
		if err != nil {
			return err
		}
		if next == l.offset {
			return nil
		}
		l.offset = next
		for _, line := range lines {
			s.Line(line)
		}
	}
	return nil
}
