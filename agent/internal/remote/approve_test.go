package remote

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

// prog is the full path of a program, which looks different on Windows.
var prog = func() string {
	if runtime.GOOS == "windows" {
		return `C:\Windows\System32\net.exe`
	}
	return "/bin/true"
}()

const ep = "11111111-2222-3333-4444-555555555555"

type kit struct {
	*Gate
	secret []byte
	priv   ed25519.PrivateKey
	at     time.Time
}

func newKit(t *testing.T) *kit {
	t.Helper()
	s, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := decodeSecret(s)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := Config{Approvers: []Approver{{Name: "phone", Secret: s}, {Name: "laptop", Key: base64.StdEncoding.EncodeToString(pub)}},
		Services: []string{"nginx"}, Commands: map[string][]string{"disk": {prog}}, Reboot: true}
	if err := cfg.Validate(nil); err != nil {
		t.Fatal(err)
	}
	g, err := OpenGate(cfg, ep, filepath.Join(t.TempDir(), "state", "approvals.json"))
	if err != nil {
		t.Fatal(err)
	}
	k := &kit{g, raw, priv, time.Unix(1_800_000_000, 0)}
	g.now = func() time.Time { return k.at }
	return k
}

func (k *kit) sign(a Approval) Approval {
	if a.Approver == "" {
		a.Approver = "phone"
	}
	if a.At == 0 {
		a.At = k.at.UnixMilli()
	}
	if a.Approver == "laptop" {
		a.Proof = hex.EncodeToString(ed25519.Sign(k.priv, a.message(ep)))
	} else {
		a.Proof = hex.EncodeToString(mac(k.secret, a.message(ep)))
	}
	return a
}

func TestAnApprovalWorksOnce(t *testing.T) {
	for _, who := range []string{"phone"} {
		k := newKit(t)
		a := k.sign(Approval{Approver: who, Action: Restart, Target: "nginx"})
		if err := k.Check(a); err != nil {
			t.Fatal(who, err)
		}
		if k.Check(a) == nil {
			t.Fatal(who, "replayed")
		}
		if k.Check(k.sign(Approval{Approver: who, Action: Reboot, At: a.At - 1})) == nil {
			t.Fatal(who, "an older one worked after a newer one")
		}
		again, err := OpenGate(k.cfg, ep, k.path) // the agent restarts
		if err != nil {
			t.Fatal(err)
		}
		again.now = k.now
		if again.Check(a) == nil {
			t.Fatal(who, "replayed after a restart")
		}
		if err := again.Check(k.sign(Approval{Approver: who, Action: Reboot, At: a.At + 1})); err != nil {
			t.Fatal(who, err)
		}
	}
}

func TestNothingOfAnApprovalCanBeChanged(t *testing.T) {
	for _, who := range []string{"phone"} {
		k := newKit(t)
		k.cfg.Services = []string{"nginx", "ssh"}
		base := k.sign(Approval{Approver: who, Action: Restart, Target: "nginx"})
		other := "laptop"
		for name, f := range map[string]func(*Approval){
			"target": func(a *Approval) { a.Target = "ssh" }, "action": func(a *Approval) { a.Action, a.Target = Reboot, "" },
			"time": func(a *Approval) { a.At++ }, "approver": func(a *Approval) { a.Approver = other },
			"unknown": func(a *Approval) { a.Approver = "nobody" }, "empty": func(a *Approval) { a.Proof = "" },
			"short": func(a *Approval) { a.Proof = a.Proof[:32] }, "not hex": func(a *Approval) { a.Proof = "zz" + a.Proof[2:] },
			"longer": func(a *Approval) { a.Proof += "00" }, "flipped": func(a *Approval) { a.Proof = flip(a.Proof) },
			"lines": func(a *Approval) { a.Action, a.Target = "restart\nnginx", "" },
		} {
			a := base
			f(&a)
			k.wrong = 0
			if k.Check(a) == nil {
				t.Error(who, name, "accepted")
			}
		}
		k.wrong = 0
		if k.Check(k.sign(Approval{Approver: "laptop", Action: Reboot})) == nil {
			t.Error("a key that opens sessions approved an action")
		}
		k.wrong = 0
		k.endpoint = "99999999-2222-3333-4444-555555555555"
		if k.Check(base) == nil {
			t.Error(who, "an approval for another machine was accepted")
		}
		k.endpoint = ep
		if err := k.Check(base); err != nil {
			t.Error(who, "refusals used the real one up:", err)
		}
	}
}

func flip(s string) string {
	if s[0] == '0' {
		return "1" + s[1:]
	}
	return "0" + s[1:]
}

func TestLineBreaksCannotMoveBetweenFields(t *testing.T) {
	k := newKit(t)
	// Both have the same message, so the proof of one fits the other.
	a := k.sign(Approval{Action: "restart\nnginx", Target: "x"})
	if k.Check(a) == nil {
		t.Fatal("accepted")
	}
	if k.Check(k.sign(Approval{Action: Restart, Target: "nginx\n1"})) == nil {
		t.Fatal("accepted")
	}
}

func TestOnlyForAFewMinutes(t *testing.T) {
	for d, ok := range map[time.Duration]bool{0: true, Valid: true, -Valid: true, Valid + time.Millisecond: false,
		-Valid - time.Millisecond: false, 24 * time.Hour: false} {
		k := newKit(t)
		err := k.Check(k.sign(Approval{Action: Reboot, At: k.at.Add(-d).UnixMilli()}))
		if (err == nil) != ok {
			t.Error(d, err)
		}
	}
}

func TestOnlyWhatTheConfigLists(t *testing.T) {
	for _, a := range []Approval{{Action: Restart, Target: "ssh"}, {Action: Restart}, {Action: Run, Target: "nginx"},
		{Action: Run, Target: prog}, {Action: Reboot, Target: "now"}, {Action: "terminal"}, {Action: ""}} {
		k := newKit(t)
		if k.Check(k.sign(a)) == nil {
			t.Error("accepted", a)
		}
	}
	k := newKit(t)
	k.cfg.Reboot = false
	if k.Check(k.sign(Approval{Action: Reboot})) == nil {
		t.Error("a reboot that is not listed was accepted")
	}
}

func TestGuessingLocks(t *testing.T) {
	k := newKit(t)
	good := k.sign(Approval{Action: Reboot})
	bad := good
	bad.Proof = flip(bad.Proof)
	for i := 0; i < maxWrong; i++ {
		_ = k.Check(bad)
	}
	if k.Check(good) == nil {
		t.Fatal("accepted while locked")
	}
	k.at = k.at.Add(lockFor)
	if err := k.Check(k.sign(Approval{Action: Reboot})); err != nil {
		t.Fatal(err)
	}
}

func TestNothingIsDoneIfItCannotBeWrittenDown(t *testing.T) {
	k := newKit(t)
	k.path = filepath.Join(k.path, "x", "y")
	if err := os.WriteFile(filepath.Dir(filepath.Dir(filepath.Dir(k.path))), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if k.Check(k.sign(Approval{Action: Reboot})) == nil {
		t.Fatal("accepted")
	}
	if len(k.last) != 0 {
		t.Fatal("remembered although it was refused")
	}
}

func TestADamagedMemoryIsNotIgnored(t *testing.T) {
	for _, s := range []string{"", "{", "null", "[]", `{"phone":"x"}`} {
		p := filepath.Join(t.TempDir(), "a.json")
		_ = os.WriteFile(p, []byte(s), 0o600)
		if _, err := OpenGate(Config{}, ep, p); err == nil {
			t.Errorf("%q was taken for nothing used yet", s)
		}
	}
	if _, err := OpenGate(Config{}, "", "x"); err == nil {
		t.Error("without an endpoint")
	}
}

func TestAtOnce(t *testing.T) {
	k := newKit(t)
	a := k.sign(Approval{Action: Reboot})
	var wg sync.WaitGroup
	var mu sync.Mutex
	n := 0
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if k.Check(a) == nil {
				mu.Lock()
				n++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if n != 1 {
		t.Fatal(n, "times")
	}
}

// The app computes the same (mobile/tests/approve.test.mjs has this very example).
func TestKnownAnswer(t *testing.T) {
	secret, err := decodeSecret("aaaq-eayE AUDA OCAJ BIFQ YDIO B4IB CEQT")
	if err != nil {
		t.Fatal(err)
	}
	a := Approval{Approver: "phone", Action: Restart, Target: "nginx", At: 1800000000000}
	if got := string(a.message(ep)); got != "siemless-remote-v1\n"+ep+"\nphone\nrestart\nnginx\n1800000000000" {
		t.Fatal(got)
	}
	if got := hex.EncodeToString(mac(secret, a.message(ep))); got != "14845a2c4c15d57cca58c2f291c1a5b15baea69eea262f2991e1452abac617bc" {
		t.Fatal(got)
	}
}

func TestConfig(t *testing.T) {
	allow, _ := netscan.ParseAllow([]string{"192.168.1.0/24"})
	s, _ := NewSecret()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub)
	ok := func() Config {
		return Config{Approvers: []Approver{{Name: "phone", Secret: s}, {Name: "laptop", Key: key}},
			Services: []string{"nginx", "a@b.service"}, Commands: map[string][]string{"x": {prog, "-a"}},
			Terminal: &Terminal{User: "ana"}, Tunnels: []string{"192.168.1.1:443", "127.0.0.1:3000"}}
	}
	if err := ok().Validate(allow); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*Config){
		"nobody": func(c *Config) { c.Approvers = nil }, "both": func(c *Config) { c.Approvers[0].Key = key },
		"neither": func(c *Config) { c.Approvers[0].Secret = "" }, "weak": func(c *Config) { c.Approvers[0].Secret = "AAAA" },
		"key": func(c *Config) { c.Approvers[1].Key = "AAAA" }, "twice": func(c *Config) { c.Approvers[1].Name = "phone" },
		"same": func(c *Config) { c.Approvers[0] = Approver{Name: "other", Key: key} }, "name": func(c *Config) { c.Approvers[0].Name = "a\nb" },
		"option": func(c *Config) { c.Services = []string{"--now"} }, "slash": func(c *Config) { c.Services = []string{"../x"} },
		"relative": func(c *Config) { c.Commands["x"] = []string{"true"} }, "no argv": func(c *Config) { c.Commands["x"] = nil },
		"zero": func(c *Config) { c.Commands["x"] = []string{prog, "a\x00b"} }, "cmd name": func(c *Config) { c.Commands["X y"] = []string{prog} },
		"no user": func(c *Config) { c.Terminal.User = "" }, "user option": func(c *Config) { c.Terminal.User = "-x" },
		"outside": func(c *Config) { c.Tunnels = []string{"192.168.2.1:443"} }, "public": func(c *Config) { c.Tunnels = []string{"1.1.1.1:443"} },
		"host name": func(c *Config) { c.Tunnels = []string{"router.lan:443"} }, "port": func(c *Config) { c.Tunnels = []string{"192.168.1.1:0"} },
		"no port": func(c *Config) { c.Tunnels = []string{"192.168.1.1"} }, "metadata": func(c *Config) { c.Tunnels = []string{"169.254.169.254:80"} },
		"loopback": func(c *Config) { c.Tunnels = []string{"127.0.0.2:80"} },
		"many":     func(c *Config) { c.Services = strings.Split(strings.Repeat("a ", maxListed)+"a", " ") },
		"crowd": func(c *Config) {
			for i := range maxApprovers {
				x, _ := NewSecret()
				c.Approvers = append(c.Approvers, Approver{Name: "p" + string(rune('a'+i)), Secret: x})
			}
		},
	} {
		c := ok()
		f(&c)
		if c.Validate(allow) == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestEachPhoneOnlyInItsOwnName(t *testing.T) {
	k := newKit(t)
	s, _ := NewSecret()
	raw, _ := decodeSecret(s)
	k.Gate.cfg.Approvers = append(k.Gate.cfg.Approvers, Approver{Name: "tablet", Secret: s})
	sign := func(secret []byte, name string) Approval {
		k.at = k.at.Add(time.Second)
		a := Approval{Approver: name, Action: Reboot, At: k.at.UnixMilli()}
		a.Proof = hex.EncodeToString(mac(secret, a.message(ep)))
		return a
	}
	for _, c := range []struct {
		secret []byte
		name   string
		ok     bool
	}{{k.secret, "phone", true}, {raw, "tablet", true}, {k.secret, "tablet", false}, {raw, "phone", false}, {k.secret, "nobody", false}, {k.secret, "laptop", false}, {raw, "tablet", true}} {
		if err := k.Check(sign(c.secret, c.name)); (err == nil) != c.ok {
			t.Error(c.name, c.ok, err)
		}
	}
}
