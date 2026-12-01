package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/netscan"
	"github.com/mrnickrushing/siemless/agent/internal/remote"
)

const remoteEP = "11111111-2222-3333-4444-555555555555"

type remoteRig struct {
	*agent
	calls  func() []call
	secret string
	ran    chan [][]string
	at     int64
}

func newRemoteRig(t *testing.T) *remoteRig {
	t.Helper()
	a, calls := rig(t, "192.168.1.0/24")
	s, err := remote.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	key, err := remote.LoadKey(filepath.Join(t.TempDir(), "remote.key"))
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.StateFile = filepath.Join(t.TempDir(), "state.json")
	a.cfg.Networks = netscan.Plain("192.168.1.0/24")
	a.st.EndpointID = remoteEP
	a.cfg.Remote = &remote.Config{Approvers: []remote.Approver{{Name: "phone", Secret: s}, {Name: "laptop", Key: remote.Public(key)}},
		Services: []string{"nginx"}, Commands: map[string][]string{"zz": {"/bin/echo", "command-line"}, "aa": {"/bin/true"}}, Tunnels: []string{"192.168.1.1:443"}}
	if a.remote, err = newRemote(a); err != nil {
		t.Fatal(err)
	}
	r := &remoteRig{agent: a, calls: calls, secret: s, ran: make(chan [][]string, 10), at: time.Now().UnixMilli()}
	a.remote.run = func(_ context.Context, steps [][]string) (string, error) { r.ran <- steps; return "output", nil }
	return r
}

func (r *remoteRig) command(action, target string) client.Command {
	r.at++
	key, _ := base32.StdEncoding.DecodeString(strings.ReplaceAll(r.secret, "-", ""))
	h := hmac.New(sha256.New, key)
	h.Write([]byte(strings.Join([]string{"siemless-remote-v1", remoteEP, "phone", action, target, strconv.FormatInt(r.at, 10)}, "\n")))
	return client.Command{ID: "c", Kind: "remote_action", Params: map[string]any{"approver": "phone", "action": action, "target": target,
		"at": float64(r.at), "proof": hex.EncodeToString(h.Sum(nil))}}
}

func (r *remoteRig) answer(t *testing.T, n int) map[string]any {
	t.Helper()
	for i := 0; i < 250 && len(r.calls()) < n; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	got := r.calls()
	if len(got) != n || got[n-1].path != "/commands/c/result" {
		t.Fatal(got)
	}
	return got[n-1].body
}

func TestRemoteActions(t *testing.T) {
	r := newRemoteRig(t)
	c := r.command("run", "zz")
	r.remote.start(context.Background(), r.agent, c)
	if b := r.answer(t, 1); b["ok"] != true || b["output"] != "output" {
		t.Fatal(b)
	}
	if got := <-r.ran; len(got) != 1 || strings.Join(got[0], " ") != "/bin/echo command-line" {
		t.Fatal(got)
	}
	changed := r.command("run", "aa")
	changed.Params["target"] = "zz"
	for i, bad := range []client.Command{c, changed, r.command("run", "rm"), r.command("restart", "sshd"), r.command("reboot", ""),
		{ID: "c", Kind: "remote_action"}, {ID: "c", Kind: "remote_action", Params: map[string]any{"at": "x", "proof": 1.0}}} {
		r.remote.start(context.Background(), r.agent, bad)
		b := r.answer(t, i+2)
		d, _ := b["details"].(map[string]any)
		if b["ok"] != false || d["refused"] != true || !strings.HasPrefix(b["output"].(string), "refused: ") {
			t.Fatal(i, b)
		}
	}
	select {
	case got := <-r.ran:
		t.Fatal("ran", got)
	default:
	}
}

func TestNothingWaitsInLine(t *testing.T) {
	r := newRemoteRig(t)
	r.at -= 10_000
	began, finish := make(chan bool, 5), make(chan bool)
	r.remote.run = func(context.Context, [][]string) (string, error) { began <- true; <-finish; return "", nil }
	r.remote.start(context.Background(), r.agent, r.command("run", "zz"))
	<-began
	later := r.command("run", "aa")
	r.remote.start(context.Background(), r.agent, later)
	if b := r.answer(t, 1); b["ok"] != false || !strings.HasPrefix(b["output"].(string), "busy") {
		t.Fatal(b)
	}
	finish <- true
	r.answer(t, 2)
	select {
	case <-began:
		t.Fatal("it waited, and was carried out")
	case <-time.After(100 * time.Millisecond):
	}
	for range 2 { // neither a refusal nor an action keeps it busy
		r.remote.start(context.Background(), r.agent, client.Command{ID: "c", Kind: "remote_action"})
	}
	r.answer(t, 4)
	r.remote.start(context.Background(), r.agent, later)
	<-began
	finish <- true
	if b := r.answer(t, 5); b["ok"] != true {
		t.Fatal(b)
	}
}

func TestRemoteIsOffUnlessTheConfigAllowsIt(t *testing.T) {
	a, calls := rig(t, "192.168.1.0/24")
	got, err := newRemote(a)
	if got != nil || err != nil || a.capabilities()["remote"] != false {
		t.Fatal(got, err, a.capabilities())
	}
	for _, kind := range []string{"remote_action", "remote_open"} {
		a.remote.start(context.Background(), a, client.Command{ID: "c", Kind: kind, Params: map[string]any{"session_id": remoteEP}})
	}
	for _, c := range calls() {
		if d, _ := c.body["details"].(map[string]any); c.body["ok"] != false || d["refused"] != true {
			t.Fatal(c)
		}
	}
	if len(calls()) != 2 {
		t.Fatal(calls())
	}
}

func TestRemoteOffersNamesOnly(t *testing.T) {
	r := newRemoteRig(t)
	b, _ := json.Marshal(r.capabilities()["remote"])
	s := string(b)
	if !strings.Contains(s, `"commands":["aa","zz"]`) || !strings.Contains(s, `"phones":["phone"]`) || !strings.Contains(s, `"computers":["laptop"]`) {
		t.Fatal(s)
	}
	for _, x := range []string{r.secret, r.cfg.Remote.Approvers[1].Key, "command-line", "/bin/"} {
		if strings.Contains(s, x) {
			t.Fatal("offers hold", x)
		}
	}
}

func TestRemoteSessionsAreLimited(t *testing.T) {
	r := newRemoteRig(t)
	for _, id := range []any{"", "../../x", remoteEP + "/../x", nil, 5.0} {
		n := len(r.calls())
		r.remote.start(context.Background(), r.agent, client.Command{ID: "c", Kind: "remote_open", Params: map[string]any{"session_id": id}})
		if b := r.answer(t, n+1); b["ok"] != false || b["output"] != "not a session" {
			t.Fatal(id, b)
		}
	}
	for range sessionsAtOnce {
		r.remote.sessions <- struct{}{}
	}
	n := len(r.calls())
	r.remote.start(context.Background(), r.agent, client.Command{ID: "c", Kind: "remote_open", Params: map[string]any{"session_id": remoteEP}})
	if b := r.answer(t, n+1); b["ok"] != false || !strings.Contains(b["output"].(string), "two sessions") {
		t.Fatal(b)
	}
}

func TestRemoteTool(t *testing.T) {
	home := t.TempDir()
	for _, k := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(k, home)
	}
	out := func(args ...string) (string, error) {
		t.Helper()
		f, _ := os.Create(filepath.Join(home, "out"))
		old := os.Stdout
		os.Stdout = f
		_, err := remoteCommand(args)
		os.Stdout = old
		f.Close()
		b, _ := os.ReadFile(f.Name())
		return string(b), err
	}
	key, err := out("my-key")
	if again, _ := out("my-key"); err != nil || again != key || remote.CheckKey(strings.TrimSpace(key)) != nil {
		t.Fatal(key, again, err)
	}
	dir, _ := bookDir()
	if info, err := os.Stat(filepath.Join(dir, "remote.key")); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
	agent, other := strings.TrimSpace(key), remote.Public(mustKey(t))
	for why, args := range map[string][]string{
		"https":          {"add", "box", agent, "http://siem.example"},
		"key":            {"add", "box", "AAAA", "https://siem.example"},
		"name":           {"add", "../box", agent, "https://siem.example"},
		"not known here": {"tunnel", "box", "code", "192.168.1.1:443"},
	} {
		if _, err := out(args...); err == nil || !strings.Contains(err.Error(), why) {
			t.Error(why, err)
		}
	}
	if _, err := out("add", "box", agent, "https://siem.example/"); err != nil {
		t.Fatal(err)
	}
	if _, err := out("add", "box", other, "https://siem.example"); err == nil || !strings.Contains(err.Error(), "another key") {
		t.Fatal(err)
	}
	if s, err := out("list"); err != nil || s != "box  "+agent+"  https://siem.example\n" {
		t.Fatal(s, err)
	}
	if _, err := out("add", "box", agent, "https://new.example"); err != nil { // the server may move, the key may not
		t.Fatal(err)
	}
	for _, listen := range []string{"0.0.0.0:1", ":1", "192.168.1.5:1", "localhost:1", "x"} {
		if _, err := out("tunnel", "-listen", listen, "box", remoteEP+"."+strings.Repeat("a", 43), "192.168.1.1:443"); err == nil || !strings.Contains(err.Error(), "this computer only") {
			t.Error(listen, err)
		}
	}
	for _, code := range []string{"", "x", remoteEP, remoteEP + ".", remoteEP + "/../a." + strings.Repeat("a", 43), remoteEP + "." + strings.Repeat("a", 43) + "\nX: y"} {
		if _, err := out("tunnel", "box", code, "192.168.1.1:443"); err == nil || !strings.Contains(err.Error(), "not a code") {
			t.Error(code, err)
		}
	}
	for _, args := range [][]string{{}, {"x"}, {"add", "box"}, {"terminal", "box"}, {"list", "x"}} {
		if n, err := remoteCommand(args); n != 2 || err != nil {
			t.Error(args, n, err)
		}
	}
	// A damaged book is not started over, because that would forget the keys in it.
	if err := os.WriteFile(filepath.Join(dir, "machines.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := out("add", "box", other, "https://siem.example"); err == nil {
		t.Fatal("a damaged book was overwritten")
	}
}

func mustKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	key, err := remote.LoadKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}
