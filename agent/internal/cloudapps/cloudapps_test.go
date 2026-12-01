package cloudapps

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

func TestCatalog(t *testing.T) {
	var apps []struct {
		ID, Name, Kind    string
		Domains, Software []string
	}
	if err := json.Unmarshal(catalog, &apps); err != nil {
		t.Fatal(err)
	}
	id, domain := regexp.MustCompile(`^[a-z0-9]{2,30}$`), regexp.MustCompile(`^([a-z0-9-]+\.)+[a-z]{2,}$`)
	for _, a := range apps {
		if !id.MatchString(a.ID) || a.Name == "" || a.Kind == "" || len(a.Domains) == 0 {
			t.Error(a)
		}
		for _, d := range a.Domains {
			if !domain.MatchString(d) || byDomain[d] != a.ID {
				t.Error(d, byDomain[d])
			}
		}
	}
	// The server has the same list: both copies must be changed together.
	other, err := os.ReadFile("../../../backend/app/data/cloud_apps.json")
	if err == nil && string(other) != string(catalog) {
		t.Error("backend/app/data/cloud_apps.json differs")
	}
}

func TestMatch(t *testing.T) {
	for name, want := range map[string]string{"slack.com": "slack", "WWW.Slack.com.": "slack", "a.b.slack.com": "slack", "assist.zoho.com": "zohoassist",
		"crm.zoho.com": "zoho", "contoso.sharepoint.com": "sharepoint", "drive.google.com": "googledrive", "google.com": "", "notslack.com": "", "slack.com.evil.example": "",
		"com": "", "": "", ".": "", "..": "", "t.me": "telegram", "at.me": ""} {
		if got, ok := Match(name); got != want || ok != (want != "") {
			t.Error(name, got, ok)
		}
	}
	if _, ok := Match(strings.Repeat("a.", 5000) + "slack.com"); ok {
		t.Error("longer than any name")
	}
}

func TestLookup(t *testing.T) {
	for line, want := range map[string]string{
		"Dec  1 10:00:00 dnsmasq[1234]: query[A] slack.com from 192.168.1.5":                                                                    "192.168.1.5 slack.com",
		"Dec  1 10:00:00 dnsmasq[1234]: 17 192.168.1.5/50000 query[AAAA] slack.com from 192.168.1.5":                                            "192.168.1.5 slack.com",
		"Dec  1 10:00:00 dnsmasq[1234]: query[PTR] 5.1.168.192.in-addr.arpa from 192.168.1.5":                                                   "",
		"Dec  1 10:00:00 dnsmasq[1234]: reply slack.com is 1.2.3.4":                                                                             "",
		"Dec  1 10:00:00 dnsmasq[1234]: query[A] slack.com from fe80::1":                                                                        "",
		"[1764583200] unbound[77:0] info: 192.168.1.5 slack.com. A IN":                                                                          "192.168.1.5 slack.com",
		"Dec 1 10:00:00 unbound: [77:0] info: 192.168.1.5 slack.com. AAAA IN NOERROR 0.01 0 60":                                                 "192.168.1.5 slack.com",
		"01-Dec-2026 10:00:00.1 queries: info: client @0x7f1 192.168.1.5#53124 (slack.com): query: slack.com IN A +E(0)K (192.168.1.1)":         "192.168.1.5 slack.com",
		"01-Dec-2026 10:00:00.1 client 192.168.1.5#53124 (slack.com): view lan: query: slack.com IN AAAA + (192.168.1.1)":                       "192.168.1.5 slack.com",
		`{"T":"2026-12-01T10:00:00Z","QH":"slack.com","QT":"A","QC":"IN","CP":"","Answer":"AAAA","IP":"192.168.1.5","Result":{},"Elapsed":100}`: "192.168.1.5 slack.com",
		`{"QH":"slack.com","QT":"TXT","IP":"192.168.1.5"}`:                                                                                      "",
		`{"QH":"slack.com","QT":"A","IP":"nobody"}`:                                                                                             "",
		`{broken`: "",
		"":        "",
		"Dec  1 10:00:00 dnsmasq[1234]: query[A] slack.com from 192.168.1.5" + strings.Repeat(" ", maxLine): "",
	} {
		who, name, ok := Lookup(line)
		got := ""
		if ok {
			got = who.String() + " " + name
		}
		if got != want {
			t.Errorf("%s: %q", line, got)
		}
	}
}

func TestOnlyAppsLeaveThisHost(t *testing.T) {
	allow, _ := netscan.ParseAllow([]string{"192.168.1.0/24"})
	s := NewSeen(allow)
	for _, l := range []string{"query[A] slack.com from 192.168.1.5", "query[A] www.slack.com from 192.168.1.5", "query[A] private-matter.example from 192.168.1.5",
		"query[A] slack.com from 10.0.0.5", "query[A] mega.nz from 192.168.1.6"} {
		s.Line(l)
	}
	s.Name("claude.ai ")
	s.Name("clinic.example")
	want := []Use{{"", "claude"}, {"192.168.1.5", "slack"}, {"192.168.1.6", "mega"}}
	got := s.Take()
	if !reflect.DeepEqual(got, want) {
		t.Error(got)
	}
	if b, _ := json.Marshal(got); strings.Contains(string(b), "example") || strings.Contains(string(b), ".com") {
		t.Error(string(b))
	}
	if len(s.Take()) != 0 {
		t.Error("reported twice")
	}
	s.Return(got)
	if !reflect.DeepEqual(s.Take(), want) {
		t.Error("lost")
	}
	many := NewSeen(allow)
	for i := 0; i < MaxUses+500; i++ {
		many.add(Use{netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String(), "slack"})
	}
	if n := len(many.Take()); n != MaxUses {
		t.Error(n)
	}
}

func TestALogIsFollowedFromItsEnd(t *testing.T) {
	allow, _ := netscan.ParseAllow([]string{"192.168.1.0/24"})
	p, s := filepath.Join(t.TempDir(), "pihole.log"), NewSeen(allow)
	write := func(text string, flag int) {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, _ = f.WriteString(text)
	}
	read := func(l *Log) []Use {
		if err := l.Read(s); err != nil {
			t.Fatal(err)
		}
		return s.Take()
	}
	write("query[A] dropbox.com from 192.168.1.5\n", os.O_APPEND)
	l := NewLog(p)
	if got := read(l); len(got) != 0 {
		t.Error("read what was there before", got)
	}
	write("query[A] slack.com from 192.168.1.5\nquery[A] zoom.us from 192.1", os.O_APPEND)
	if got := read(l); !reflect.DeepEqual(got, []Use{{"192.168.1.5", "slack"}}) {
		t.Error(got)
	}
	write("68.1.6\n", os.O_APPEND)
	if got := read(l); !reflect.DeepEqual(got, []Use{{"192.168.1.6", "zoom"}}) {
		t.Error(got)
	}
	write("query[A] box.com from 192.168.1.7\n", os.O_TRUNC) // rotated
	if got := read(l); !reflect.DeepEqual(got, []Use{{"192.168.1.7", "box"}}) {
		t.Error(got)
	}
	late := NewLog(filepath.Join(t.TempDir(), "later.log")) // the DNS server has not written anything yet
	if got := read(late); len(got) != 0 {
		t.Error(got)
	}
	p = late.path
	write("query[A] box.com from 192.168.1.7\n", os.O_APPEND)
	if got := read(late); len(got) != 1 {
		t.Error("missed what came first", got)
	}
}

func FuzzLookup(f *testing.F) {
	f.Add("query[A] slack.com from 192.168.1.5")
	f.Add(`{"QH":"slack.com","QT":"A","IP":"192.168.1.5"}`)
	f.Fuzz(func(t *testing.T, s string) {
		if who, name, ok := Lookup(s); ok {
			if !who.Is4() {
				t.Error(who)
			}
			Match(name)
		}
	})
}

func TestLookupsThatAreLeftOut(t *testing.T) {
	long := strings.Repeat("x", maxLine)
	for _, l := range []string{long + " query[A] slack.com from 192.168.1.5", `{"IP":"fd00::5","QH":"slack.com","QT":"A"}`, `{"IP":"","QH":"slack.com","QT":"A"}`} {
		if _, _, ok := Lookup(l); ok {
			t.Error(l[max(0, len(l)-60):])
		}
	}
}
