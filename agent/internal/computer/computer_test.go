package computer

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	if err := (Config{Services: []string{"nginx", "postgresql@16-main.service", "MSSQL$SQLEXPRESS", "Print Spooler"}, SpeedURL: "https://example.com/25MB.bin"}).Validate(); err != nil {
		t.Error(err)
	}
	for _, c := range []Config{{Services: []string{"--root=/x"}}, {Services: []string{"a;b"}}, {Services: []string{""}}, {Services: []string{"a/b"}}, {Services: []string{"a\nb"}},
		{Services: []string{"nginx", "NGINX"}}, {Services: strings.Split(strings.Repeat("a,", 20)+"b", ",")}, {SpeedURL: "http://example.com/x"},
		{SpeedURL: "https://me:pw@example.com/x"}, {SpeedURL: "https://"}, {SpeedURL: "file:///etc/passwd"}} {
		if c.Validate() == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestProc(t *testing.T) {
	if b, a := parseStat("cpu  100 5 45 800 50 0 0 0 33 0\ncpu0 1 2 3 4\n"); b != 150 || a != 1000 {
		t.Error(b, a)
	}
	for _, s := range []string{"", "cpu", "cpu a b c d e", "intr 1 2 3 4 5"} {
		if b, a := parseStat(s); b != 0 || a != 0 {
			t.Error(s, b, a)
		}
	}
	u, tot, su, st := parseMeminfo("MemTotal: 1000 kB\nMemFree: 1 kB\nMemAvailable: 400 kB\nSwapTotal: 50 kB\nSwapFree: 20 kB\n")
	if u != 600*1024 || tot != 1000*1024 || su != 30*1024 || st != 50*1024 {
		t.Error(u, tot, su, st)
	}
	if u, _, _, _ := parseMeminfo("MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 150 kB\n"); u != 700*1024 {
		t.Error(u)
	}
	if u, tot, _, _ := parseMeminfo("MemTotal: 10 kB\nMemAvailable: 90 kB"); u != 0 || tot != 10240 {
		t.Error("more free than there is", u, tot)
	}
	name, ticks, pages, ok := parsePid("42 (a) b (c) S 1 42 42 0 -1 4194560 1 2 3 4 70 30 5 6 20 0 1 0 100 5000 250 18446744073709551615 1")
	if !ok || name != "a) b (c" || ticks != 100 || pages != 250 {
		t.Error(name, ticks, pages, ok)
	}
	for _, s := range []string{"", "1 (x", "1 x)", "1 )x( S", "1 (x) S 1 2"} {
		if _, _, _, ok := parsePid(s); ok {
			t.Error(s)
		}
	}
	if got := parseOSRelease("NAME=x\nPRETTY_NAME=\"Debian GNU/Linux 13\"\n"); got != "Debian GNU/Linux 13" {
		t.Error(got)
	}
}

func TestMounts(t *testing.T) {
	got := parseMounts(`/dev/sda2 /var/lib/docker/x ext4 rw 0 0
/dev/sda2 / ext4 rw 0 0
/dev/sda2 /home ext4 rw 0 0
/dev/sda1 /boot/efi vfat rw 0 0
/dev/loop3 /snap/core/1 squashfs ro 0 0
/dev/sr0 /media/cd iso9660 ro 0 0
/dev/loop9 /mnt/x ext4 rw 0 0
tank/data /tank zfs rw 0 0
proc /proc proc rw 0 0
tmpfs /run tmpfs rw 0 0
nas:/x /mnt/nas nfs4 rw 0 0
//nas/y /mnt/smb cifs rw 0 0
/dev/sdb1 /mnt/my\040disk ext4 rw 0 0
/dev/vdb /etc/hosts ext4 rw 0 0
bad
`)
	want := []mount{{"/dev/sda2", "/"}, {"/dev/sda1", "/boot/efi"}, {"tank/data", "/tank"}, {"/dev/sdb1", "/mnt/my disk"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	if got := parseMounts("overlay / overlay rw 0 0\n"); len(got) != 1 {
		t.Error("a container has no disk", got)
	}
}

const routes = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
	"eth0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
	"wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" +
	"eth1\t00000000\t0201A8C0\t0002\t0\t0\t1\t00000000\t0\t0\t0\n" + // not up
	"tun0\t00000000\t0301A8C0\t0003\t0\t0\t0\t00000080\t0\t0\t0\n" + // half of the internet
	"eth0\t0001A8C0\t00000000\t0001\t0\t0\t50\t00FFFFFF\t0\t0\t0\n"

func TestNetwork(t *testing.T) {
	if gw, dev, ok := parseRoute(routes); gw != netip.MustParseAddr("192.168.1.254") || dev != "wlan0" || !ok {
		t.Error(gw, dev, ok)
	}
	if _, dev, ok := parseRoute("x\ntun0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n"); ok || dev != "tun0" {
		t.Error("a tunnel has no router", dev, ok)
	}
	s := "Inter-|   Receive\n face |bytes\n    lo: 1 0 0 0 0 0 0 0 1 0\n wlan0:5000 1 0 0 0 0 0 0 700 1 0 0\n wlan01: 1 1 1 1 1 1 1 1 1\n"
	if in, out, ok := parseNetDev(s, "wlan0"); in != 5000 || out != 700 || !ok {
		t.Error(in, out, ok)
	}
	if _, _, ok := parseNetDev(s, "wlan"); ok {
		t.Error("another interface")
	}
	if addr4(0x0101A8C0).String() != "192.168.1.1" {
		t.Error(addr4(0x0101A8C0))
	}
}

func TestServices(t *testing.T) {
	got := parseUnits("LoadState=loaded\nActiveState=active\n\nLoadState=not-found\nActiveState=inactive\n\nLoadState=loaded\nActiveState=failed\n\nLoadState=loaded\nActiveState=activating\n\nActiveState=inactive\nLoadState=masked\n",
		[]string{"a", "b", "c", "d", "e"})
	want := []Service{{"a", "running"}, {"b", "missing"}, {"c", "stopped"}, {"d", "changing"}, {"e", "stopped"}}
	if !reflect.DeepEqual(got, want) {
		t.Error(got)
	}
	// What cannot be assigned for sure must not look like a stopped service.
	for _, s := range []string{"", "LoadState=loaded\nActiveState=active\n", "LoadState=loaded\n\nLoadState=loaded\n"} {
		if got := parseUnits(s, []string{"a", "b"}); got != nil {
			t.Error(s, got)
		}
	}
}

func TestServicesNobodyKnowsAnythingAbout(t *testing.T) {
	got := complete([]Service{{"b", "running"}}, []string{"a", "b"})
	if !reflect.DeepEqual(got, []Service{{"a", "unknown"}, {"b", "running"}}) {
		t.Error(got)
	}
	t.Setenv("PATH", "/nowhere")
	r := NewReader(Config{Services: []string{"a"}}).Read(context.Background())
	if len(r.Services) != 1 || r.Services[0].State != "unknown" && r.Services[0].State != "missing" {
		t.Error(r.Services)
	}
}

func TestWifi(t *testing.T) {
	w := parseIwLink("Connected to 00:00:5e:00:53:01 (on wlan0)\n\tSSID: Caf\\xc3\\xa9: upstairs\n\tfreq: 2412.0\n\tsignal: -62 dBm\n\trx bitrate: 130.0 MBit/s MCS 15\n\ttx bitrate: 104.0 MBit/s\n")
	if w == nil || *w != (Wifi{"Café: upstairs", 76, 130}) {
		t.Errorf("%+v", w)
	}
	if w := parseIwLink("Not connected.\n"); w != nil {
		t.Error(w)
	}
	if w := parseWireless("Inter-| sta-|   Quality\n face | tus | link level noise\n wlan0: 0000   48.  -62.  -256        0\n", "wlan0"); w == nil || w.Signal != 76 {
		t.Error(w)
	}
	for dbm, want := range map[float64]int{-30: 100, -50: 100, -75: 50, -100: 0, -120: 0} {
		if percent(dbm) != want {
			t.Error(dbm, percent(dbm))
		}
	}
	en := "\r\nThere is 1 interface on the system: \r\n\r\n    Name                   : Wi-Fi\r\n    Physical address       : 00:00:5e:00:53:02\r\n    State                  : connected\r\n    SSID                   : Home: 5G\r\n    BSSID                  : 00:00:5e:00:53:01\r\n    Receive rate (Mbps)    : 866.7\r\n    Transmit rate (Mbps)   : 780\r\n    Signal                 : 91% \r\n    Profile                : Home\r\n"
	if w := parseNetsh(en); w == nil || *w != (Wifi{"Home: 5G", 91, 866.7}) {
		t.Errorf("%+v", w)
	}
	de := "    Name                   : WLAN\r\n    Status                 : Verbunden\r\n    SSID                   : Heim\r\n    BSSID                  : 00:00:5e:00:53:01\r\n    Empfangsrate (Mbps)    : 144,4\r\n    Signal                 : 77%\r\n"
	if w := parseNetsh(de); w == nil || *w != (Wifi{"Heim", 77, 144.4}) {
		t.Errorf("%+v", w)
	}
	for _, s := range []string{"", "    State : disconnected\r\n", "There is no wireless interface on the system.", "    Signal : 400%"} {
		if w := parseNetsh(s); w != nil {
			t.Error(s, w)
		}
	}
}

func TestWindowsName(t *testing.T) {
	for _, c := range []struct {
		major, minor, build uint32
		server              bool
		want                string
	}{{10, 0, 22631, false, "Windows 11"}, {10, 0, 19045, false, "Windows 10"}, {10, 0, 20348, true, "Windows Server 2022"}, {10, 0, 26100, true, "Windows Server 2025"},
		{10, 0, 17763, true, "Windows Server 2019"}, {10, 0, 14393, true, "Windows Server 2016"}, {6, 3, 9600, true, "Windows Server"}, {6, 1, 7601, false, "Windows 6.1"}} {
		if got := windowsName(c.major, c.minor, c.build, c.server); got != c.want {
			t.Error(got, c.want)
		}
	}
}

func TestRates(t *testing.T) {
	at := time.Now()
	a := counters{at: at, busy: 100, all: 1000, ifIndex: "eth0", in: 1000, out: 500}
	b := counters{at: at.Add(10 * time.Second), busy: 350, all: 2000, ifIndex: "eth0", in: 11000, out: 1750}
	cpu, in, out := rates(a, b)
	if cpu == nil || *cpu != 25 || in == nil || *in != 8000 || out == nil || *out != 1000 {
		t.Error(cpu, in, out)
	}
	if cpu, in, _ := rates(counters{}, b); cpu != nil || in != nil {
		t.Error("the first reading has no rates")
	}
	b.ifIndex = "wlan0"
	if _, in, _ := rates(a, b); in != nil {
		t.Error("another connection")
	}
	b.ifIndex, b.out = "eth0", 1
	if _, in, out := rates(a, b); in != nil || out != nil {
		t.Error("counters started over")
	}
	if cpu, _, _ := rates(b, a); cpu != nil {
		t.Error("time went backwards")
	}
}

func TestTop(t *testing.T) {
	a := counters{all: 1000, procs: map[int]uint64{1: 10, 2: 10, 3: 5, 4: 900}, procsNames: map[int]string{1: "web", 2: "web", 3: "old", 4: "idle"}}
	b := counters{all: 2000, procs: map[int]uint64{1: 110, 2: 60, 3: 500, 4: 900, 9: 800}, procsNames: map[int]string{1: "web", 2: "web", 3: "new", 4: "idle", 9: "started"}}
	got := top(a, b, map[int]uint64{1: 10, 2: 20, 4: 500})
	want := []Process{{"web", 15, 30}, {"idle", 0, 500}}
	if !reflect.DeepEqual(got, want) {
		t.Error(got)
	}
	for i := 10; i < 100; i++ {
		b.procsNames[i], b.procs[i] = "p"+strings.Repeat("x", i), 1
	}
	if got := top(a, b, map[int]uint64{}); len(got) > 2*topProcesses {
		t.Error(len(got))
	}
}

func TestPrintable(t *testing.T) {
	if got := printable(" a\x1b[31m\nb\u0085\xffc ", 100); got != "a[31mbc" {
		t.Errorf("%q", got)
	}
	if got := printable(strings.Repeat("x", 99), 10); len(got) != 10 {
		t.Error(got)
	}
}

func TestThisComputer(t *testing.T) {
	r := NewReader(Config{Processes: true, AlwaysOn: true})
	first := r.Read(context.Background())
	if first.CPU != nil || first.InBps != nil {
		t.Error("rates out of nothing")
	}
	end := time.Now().Add(400 * time.Millisecond)
	for x := 0; time.Now().Before(end); x++ {
		_ = strings.Repeat("x", x%100)
	}
	got := r.Read(context.Background())
	if got.CPU == nil || *got.CPU <= 0 || *got.CPU > 100 || got.MemTotal == 0 || got.MemUsed == 0 || got.MemUsed > got.MemTotal || got.Uptime <= 0 ||
		got.Cores < 1 || got.OS == "" || len(got.Disks) == 0 || len(got.Processes) == 0 || !got.AlwaysOn || len(got.Services) != 0 || got.Wifi != nil {
		t.Errorf("%+v", got)
	}
	for _, d := range got.Disks {
		if d.Total == 0 || d.Used > d.Total || d.Name == "" {
			t.Error(d)
		}
	}
	busy := false
	for _, p := range got.Processes {
		busy = busy || p.CPU > 0 && strings.HasPrefix(p.Name, "computer.test")
	}
	if !busy {
		t.Error("this test is not among the busy programs", got.Processes)
	}
	t.Logf("%+v cpu=%.1f", got, *got.CPU)
}

func TestSpeed(t *testing.T) {
	size, status, pause := 3<<20, 200, time.Duration(0)
	var asked *http.Request
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r
		if r.URL.Path == "/away" {
			http.Redirect(w, r, "https://example.invalid/x", 302)
			return
		}
		if r.URL.Path == "/here" {
			http.Redirect(w, r, "/file", 302)
			return
		}
		w.WriteHeader(status)
		for n := 0; n < size; n += 1 << 20 {
			if _, err := w.Write(make([]byte, min(1<<20, size-n))); err != nil {
				return
			}
			time.Sleep(pause)
		}
	}))
	defer s.Close()
	rt, ctx := s.Client().Transport, context.Background()
	pause = 100 * time.Millisecond
	if got, err := Speed(ctx, s.URL+"/here", rt); err != nil || got < 30 || got > 130 { // 3 MB in 0.2 to 0.3 seconds
		t.Error(got, err)
	}
	if asked.Header.Get("Authorization") != "" || asked.Header.Get("Accept-Encoding") != "identity" {
		t.Error(asked.Header)
	}
	pause = 0
	if _, err := Speed(ctx, s.URL+"/away", rt); err == nil || !strings.Contains(err.Error(), "another address") {
		t.Error(err)
	}
	size = 1000
	if _, err := Speed(ctx, s.URL+"/file", rt); err == nil || !strings.Contains(err.Error(), "too small") {
		t.Error(err)
	}
	status, size = 404, 3<<20
	if _, err := Speed(ctx, s.URL+"/file", rt); err == nil {
		t.Error("an error page is not a download")
	}
	status, size = 200, 400<<20 // more than is ever taken
	begin := time.Now()
	if _, err := Speed(ctx, s.URL+"/file", rt); err != nil || time.Since(begin) > 10*time.Second {
		t.Error(err, time.Since(begin))
	}
}

func FuzzParse(f *testing.F) {
	f.Add(routes)
	f.Add("cpu 1 2 3 4 5\nMemTotal: 1 kB\n/dev/sda / ext4 rw\n1 (x) S 1 2 3\n    Signal : 9%\n signal: -1 dBm")
	f.Fuzz(func(t *testing.T, s string) {
		parseStat(s)
		if used, total, su, st := parseMeminfo(s); used > total || su > st {
			t.Error(used, total, su, st)
		}
		parseMounts(s)
		parseRoute(s)
		parseNetDev(s, "wlan0")
		parsePid(s)
		parseOSRelease(s)
		parseUnits(s, []string{"a"})
		for _, w := range []*Wifi{parseIwLink(s), parseWireless(s, "wlan0"), parseNetsh(s)} {
			if w != nil && (w.Signal < 0 || w.Signal > 100) {
				t.Error(w)
			}
		}
	})
}

func TestDisksAreBounded(t *testing.T) {
	got := bounded(append(make([]Disk, maxDisks+3), Disk{}))
	if len(got) != 16 {
		t.Error(len(got))
	}
	if got := bounded([]Disk{{Name: "/a\x1bb" + strings.Repeat("x", 300)}}); !strings.HasPrefix(got[0].Name, "/abxx") || len(got[0].Name) > 200 {
		t.Error(got)
	}
}

func TestCountersThatStartedOver(t *testing.T) {
	now := time.Now()
	before := counters{at: now.Add(-time.Minute), ifIndex: "2", in: 100, out: 100}
	for _, after := range []counters{{at: now, ifIndex: "2", in: 50, out: 200}, {at: now, ifIndex: "2", in: 200, out: 50}} {
		if _, in, out := rates(before, after); in != nil || out != nil {
			t.Error(after)
		}
	}
}

type answers func(*http.Request) *http.Response

func (f answers) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }

type endless struct{ n int }

func (e *endless) Read(b []byte) (int, error) { e.n += len(b); return len(b), nil }
func (e *endless) Close() error               { return nil }

func TestSpeedDoesNotFallBackToHTTP(t *testing.T) {
	asked := 0
	_, err := Speed(context.Background(), "https://files.example/x", answers(func(r *http.Request) *http.Response {
		asked++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"http://files.example/x"}}, Body: http.NoBody, Request: r}
	}))
	if err == nil || asked != 1 {
		t.Error(err, asked)
	}
}

func TestSpeedStopsAfterSoMuch(t *testing.T) {
	body := &endless{}
	mbps, err := Speed(context.Background(), "https://files.example/x", answers(func(r *http.Request) *http.Response {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: body, Request: r}
	}))
	if err != nil || mbps <= 0 || body.n > speedBytes+64<<10 {
		t.Error(mbps, err, body.n)
	}
}
