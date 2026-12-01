package devconf

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/netscan"
)

var local = netip.MustParseAddr("127.0.0.1")

func run(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatal(name, string(out), err)
	}
}

// device is a real sshd that answers a login with a file.
func device(t *testing.T, typ, answer string) (Device, func(string)) {
	t.Helper()
	sshd := "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil || runtime.GOOS != "linux" {
		t.Skip("no sshd here")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("no ssh here")
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := func(n string) string { return filepath.Join(dir, n) }
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", p("host"))
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", p("client"))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	set := func(s string) {
		if err := os.WriteFile(p("answer"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set(answer)
	pub, _ := os.ReadFile(p("client.pub"))
	host, _ := os.ReadFile(p("host.pub"))
	_ = os.WriteFile(p("authorized"), pub, 0o600)
	_ = os.WriteFile(p("known"), []byte(fmt.Sprintf("[127.0.0.1]:%d %s", port, host)), 0o600)
	conf := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nStrictModes no\nUsePAM no\nPidFile none\n"+
		"PasswordAuthentication no\nForceCommand echo \"$SSH_ORIGINAL_COMMAND\" > %s; env > %s; cat %s\n", port, p("host"), p("authorized"), p("asked"), p("env"), p("answer"))
	_ = os.WriteFile(p("conf"), []byte(conf), 0o600)
	// Newer versions shut out an address that fails to log in, as these tests do. Older ones do not know the setting.
	_ = os.WriteFile(p("conf"), []byte("PerSourcePenalties no\n"+conf), 0o600)
	if exec.Command(sshd, "-t", "-f", p("conf")).Run() != nil {
		_ = os.WriteFile(p("conf"), []byte(conf), 0o600)
	}
	cmd := exec.Command(sshd, "-D", "-e", "-f", p("conf"))
	var log strings.Builder
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			c.Close()
			break
		}
		if i > 100 {
			t.Skip("sshd does not run here: " + log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return Device{Address: "127.0.0.1", Type: typ, User: u.Username, Key: p("client"), KnownHosts: p("known"), Port: port}, set
}

func sample(t *testing.T, name string) string {
	b, err := os.ReadFile("testdata/" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBackupOverSSH(t *testing.T) {
	raw := sample(t, "ios")
	d, set := device(t, "ios", raw)
	t.Setenv("SSH_AUTH_SOCK", "/nonexistent")
	t.Setenv("SIEMLESS_ENROLL_TOKEN", "tok")
	dir := filepath.Join(t.TempDir(), "configs")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	clean, err := s.Backup(context.Background(), d, local)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(clean, "ZQ") || !strings.Contains(clean, "hostname core-switch") {
		t.Error(clean)
	}
	if asked, _ := os.ReadFile(filepath.Join(filepath.Dir(d.Key), "asked")); string(asked) != "show running-config\n" {
		t.Errorf("asked %q", asked)
	}
	again, err := s.Backup(context.Background(), d, local)
	if err != nil || again != clean {
		t.Error("the same configuration is not the same", err)
	}
	files, _ := versions(filepath.Join(dir, "127.0.0.1"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	path := filepath.Join(dir, "127.0.0.1", files[0])
	if b, _ := os.ReadFile(path); string(b) != raw {
		t.Error("what is kept here is not complete")
	}
	for _, f := range []string{dir, filepath.Dir(path), path, filepath.Join(dir, "mark.key")} {
		if info, err := os.Stat(f); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Error(f, "is open to others", err)
		}
	}
	set(strings.Replace(raw, "ZQradkey", "ZQanother", 1))
	if changed, err := s.Backup(context.Background(), d, local); err != nil || changed == clean || strings.Contains(changed, "ZQ") {
		t.Error("a changed password does not show", err)
	}
	if files, _ := versions(filepath.Join(dir, "127.0.0.1")); len(files) != 2 {
		t.Error(files)
	}
	s2, err := Open(dir) // after a restart
	if err != nil || string(s2.key) != string(s.key) {
		t.Error("another key", err)
	}
}

func TestWhatGoesWrong(t *testing.T) {
	d, set := device(t, "ios", sample(t, "ios"))
	fails := func(why string, d Device) {
		t.Helper()
		out, err := Fetch(context.Background(), d, local)
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v %.60q", why, err, out)
		}
	}
	dir := t.TempDir()
	other := filepath.Join(dir, "other")
	run(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other)
	pub, _ := os.ReadFile(other + ".pub")

	x := d
	x.KnownHosts = filepath.Join(dir, "empty")
	_ = os.WriteFile(x.KnownHosts, nil, 0o600)
	fails("not in known_hosts", x)
	_ = os.WriteFile(x.KnownHosts, []byte(fmt.Sprintf("[127.0.0.1]:%d %s", d.Port, pub)), 0o600)
	fails("something else answers", x)
	x = d
	x.Key = other
	fails("refuses this user or key", x)
	x.Key = filepath.Join(dir, "missing")
	fails("cannot be read", x)
	_ = os.Chmod(other, 0o644)
	x.Key = other
	fails("chmod 600", x)
	x = d
	x.Port = 1
	fails("does not answer on its SSH port", x)
	for answer, why := range map[string]string{"": "sent nothing", "hostname a\n": "not a complete", "version 15\nend\n--More--\n": "paging",
		"\n% Invalid input detected\n": "does not let this user", strings.Repeat("x\n", 600000): "larger than 1 MB"} {
		set(answer)
		fails(why, d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Fetch(ctx, d, local); err == nil {
		t.Error("ran although it was stopped")
	}
}

func TestSSHDecidesNothing(t *testing.T) {
	d := Device{Address: "192.168.1.2", Type: "junos", User: "backup", Key: "/k", KnownHosts: "/h h", Port: 2222}
	a := strings.Join(arguments(d, netip.MustParseAddr("192.168.1.2")), " ")
	for _, want := range []string{"-F none", "StrictHostKeyChecking=yes", `UserKnownHostsFile="/h h"`, "GlobalKnownHostsFile=none", "BatchMode=yes", "IdentityAgent=none",
		"IdentitiesOnly=yes", "PasswordAuthentication=no", "ProxyCommand=none", "ClearAllForwardings=yes", "PermitLocalCommand=no",
		"-p 2222 -l backup -- 192.168.1.2 show configuration | display set | no-more"} {
		if !strings.Contains(a, want) {
			t.Error("without", want)
		}
	}
	if strings.Contains(a, "ssh-rsa") {
		t.Error("old algorithms although nobody asked for them")
	}
	for name, k := range kinds {
		for _, bad := range []string{";", "&", ">", "`", "$", "configure", "set ", "write", "copy", "delete", "reload", "reboot"} {
			if strings.Contains(strings.ReplaceAll(k.command, "display set", ""), bad) {
				t.Error(name, "does more than read:", k.command)
			}
		}
	}
}

func TestDeviceConfig(t *testing.T) {
	allow, _ := netscan.ParseAllow([]string{"192.168.1.0/24"})
	ok := Device{Address: "192.168.1.2", Type: "ios", User: "backup", Key: "/k", KnownHosts: "/h"}
	if err := ok.Validate(allow); err != nil {
		t.Error(err)
	}
	for why, change := range map[string]func(*Device){
		"list of networks": func(d *Device) { d.Address = "8.8.8.8" }, "not an address": func(d *Device) { d.Address = "-oProxyCommand=x" },
		"one of ios": func(d *Device) { d.Type = "bash" }, "user name": func(d *Device) { d.User = "-oProxyCommand=x" },
		"user name ": func(d *Device) { d.User = "a b" }, "full paths": func(d *Device) { d.Key = "k" }, "full paths of": func(d *Device) { d.KnownHosts = "" },
		"bad port": func(d *Device) { d.Port = 70000 },
	} {
		d := ok
		change(&d)
		if err := d.Validate(allow); err == nil || !strings.Contains(err.Error(), strings.TrimSpace(why)) {
			t.Error(why, err)
		}
	}
}

func TestOldVersionsGo(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < keepVersions+5; i++ {
		if err := s.Keep(local, fmt.Sprint("raw ", i), fmt.Sprint("clean ", i), now.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := versions(filepath.Join(s.dir, "127.0.0.1"))
	if len(files) != keepVersions {
		t.Fatal(len(files))
	}
	if b, _ := os.ReadFile(filepath.Join(s.dir, "127.0.0.1", files[0])); string(b) != "raw 5" {
		t.Error(string(b))
	}
	for _, raw := range []string{"set passwd ENC old", "set passwd ENC new"} { // FortiOS: the same once it is cleaned
		if err := s.Keep(local, raw, "set passwd <removed>", now.Add(1000*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	files, _ = versions(filepath.Join(s.dir, "127.0.0.1"))
	if b, _ := os.ReadFile(filepath.Join(s.dir, "127.0.0.1", files[len(files)-1])); len(files) != keepVersions || string(b) != "set passwd ENC new" {
		t.Error("the backup has the old password", len(files), string(b))
	}
	if _, err := s.Clean(Device{Type: "ios"}, local, strings.Repeat("interface x\n", 60000)); err == nil {
		t.Error("too large to send")
	}
}
