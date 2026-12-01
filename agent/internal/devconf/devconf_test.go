package devconf

import (
	"encoding/base64"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

func redact(name, s string) string {
	r := redactor{testKey, "192.168.1.2"}
	if kinds[name].noMark {
		r.key = nil
	}
	return r.Redact(name, tidy(name, s))
}

// Every secret in these starts with ZQ or is listed with them. None may come out.
func TestNoSecretComesOut(t *testing.T) {
	for _, name := range strings.Fields("ios nxos eos junos routeros fortios openwrt pfsense") {
		raw, err := os.ReadFile("testdata/" + name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		if err := whole(name, string(raw)); err != nil {
			t.Error(name, err)
		}
		out := redact(name, string(raw))
		if n := strings.Count(string(raw), "ZQ"); n < 8 {
			t.Error(name, "has too few secrets to say anything", n)
		}
		for i, line := range strings.Split(out, "\n") {
			if strings.Contains(strings.ToUpper(line), "ZQ") {
				t.Errorf("%s line %d: %s", name, i+1, line)
			}
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if w, ok := strings.CutPrefix(line, "KEEP "); ok {
				t.Fatal(w)
			}
		}
		keep, err := os.ReadFile("testdata/" + name + ".keep")
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range strings.Split(strings.TrimSpace(string(keep)), "\n") {
			if !strings.Contains(out, w) {
				t.Errorf("%s: %q is gone, so a change of it would not be seen\n%s", name, w, out)
			}
		}
	}
}

// A secret after any of the usual words, in any of the usual ways of writing it.
func TestSecretsInManyForms(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	names := strings.Fields("password passwd passphrase secret community psk pre-shared-key preshared-key private-key private_key " +
		"key token api-key apikey auth-password priv-password wpa2-pre-shared-key wpa_passphrase md5 authentication-key psksecret " +
		"key-string shared-secret radius-secret admin-password userPassword http_passwd sae_password encrypted-password")
	for _, n := range names {
		for _, form := range []string{"%s %s", " %s %s", "set %s %s", "set x y %s %s", "option %s '%s'", `set %s "%s"`, "add name=a %s=%s disabled=no",
			"%s = %s", "%s: %s", "%s 7 %s", "%s 0 %s extra", "username x %s %s", "\t%s\t%s", `"%s": "%s"`, "x %s=%s", `add comment="a b" %s="%s"`, "%s=\"%s x y\""} {
			secret := fmt.Sprintf("zq%05d", rnd.Intn(99999))
			for _, kind := range []string{"ios", "routeros", "fortios", "openwrt", "pfsense"} {
				line := fmt.Sprintf(form, n, secret)
				if out := redact(kind, "a\n"+line+"\nb\n"); strings.Contains(out, secret) {
					t.Errorf("%s: %q came out as %q", kind, line, out)
				}
			}
		}
	}
}

func TestBlocksAreRemovedWhole(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\nZQAAA\nZQBBB\n-----END RSA PRIVATE KEY-----"
	for _, s := range []string{pem, "set private-key \"" + pem + "\"\nset x y", "option data '" + pem + "'", "set ca \"" + pem + "\"", "x\n" + pem[:40] + "\nZQ cut off"} {
		out := redact("fortios", "start\n"+s+"\nafter\n")
		if strings.Contains(out, "ZQ") {
			t.Error(out)
		}
		if !strings.Contains(s, "cut off") && !strings.Contains(out, "after") {
			t.Error("what follows is gone", out)
		}
	}
	out := redact("openwrt", "config x\n\toption private_key 'ZQ one\nZQ two\nZQ three'\n\toption after 1\n")
	if strings.Contains(out, "ZQ") || !strings.Contains(out, "option after 1") {
		t.Error(out)
	}
}

func TestAWrappedLineDoesNotSplitAPasswordFromItsName(t *testing.T) {
	out := redact("routeros", "/ppp secret\nadd name=a password=\\\n    ZQ123 service=any\nadd name=b pass\\\n    word=ZQ456\n")
	if strings.Contains(out, "ZQ") {
		t.Error(out)
	}
}

func TestSecretsWithoutAWordThatHintsAtThem(t *testing.T) {
	for kind, text := range map[string]string{
		"ios":      "alias exec x $6$salt$zqhash.with/chars\n description see https://joe:zqpw@example.com/x and http://h/?sig=zqsig&a=1\n",
		"junos":    "set apply-macro x $9$zqjunos\nset x k0123456789abcdef0123456789abcdef\nset y zqA1b2C3d4E5f6G7h8I9j0K1l2M3n4\n",
		"pfsense":  "<pfsense>\n<a>1</a>\n<bindpw>zqone\nzqtwo\n",
		"opnsense": "<opnsense>\n<password attr=\"1\">zqone</password><x>2</x>\n<otp_seed>zqtwo</otp_seed>\n</opnsense>\n",
	} {
		if out := redact(kind, text); strings.Contains(strings.ToLower(out), "zq") || strings.Contains(out, "cdef") {
			t.Error(kind, out)
		}
	}
	rnd := rand.New(rand.NewSource(3))
	missed := 0
	for i := 0; i < 100000; i++ { // keys as they are usually written, without anything that hints at them
		b := make([]byte, 24)
		rnd.Read(b)
		if k := base64.StdEncoding.EncodeToString(b); strings.Contains(redact("ios", "x "+k), k[8:20]) {
			missed++
		}
	}
	if t.Logf("%d of 100000 missed", missed); missed > 10 { // a few look like words by chance
		t.Error(missed, "keys come out")
	}
	for _, name := range []string{"TenGigabitEthernet1/0/24", "TwentyFiveGigE1/0/24", "HundredGigabitEthernet1/0/24.100", "FortyGigabitEthernet1/1/1",
		"fd00:1234:5678:9abc:def0:1234:5678:9abc/128"} {
		if out := redact("ios", "interface "+name); out != "interface "+name+"\n" {
			t.Error("a name is taken for a secret", out)
		}
	}
	if out := redact("ios", "interface TenGigabitEthernet1/0/24\n ip address 192.168.100.200 255.255.255.0\n"); strings.Contains(out, "removed") {
		t.Error("ordinary words are taken for secrets", out)
	}
}

func TestMarks(t *testing.T) {
	a, b, c := redact("ios", "enable secret one"), redact("ios", "enable secret one"), redact("ios", "enable secret two")
	if a != b || a == c || !strings.Contains(a, "<removed:") {
		t.Error(a, b, c)
	}
	if other := (redactor{testKey, "192.168.1.3"}).Redact("ios", "enable secret one"); other == a {
		t.Error("shows that two devices share a password")
	}
	if other := (redactor{[]byte("another"), "192.168.1.2"}).Redact("ios", "enable secret one"); other == a {
		t.Error("does not depend on the key")
	}
	if x := redact("fortios", "set passwd ENC abc"); x != redact("fortios", "set passwd ENC def") {
		t.Error("FortiOS scrambles anew each time", x)
	}
}

func TestWhatChangesByItselfIsLeftOut(t *testing.T) {
	for name, lines := range map[string][2]string{
		"ios":      {"! Last configuration change at 10:00:00 UTC Mon Nov 30 2026\nhostname a", "! Last configuration change at 11:00:00 UTC Mon Nov 30 2026\nhostname a"},
		"routeros": {"# nov/30/2026 10:00:00 by RouterOS 7.14.2\n/ip", "# dec/01/2026 10:00:00 by RouterOS 7.14.2\n/ip"},
		"pfsense":  {"<pfsense>\n\t<revision>\n\t\t<time>1</time>\n\t</revision>\n</pfsense>", "<pfsense>\n\t<revision>\n\t\t<time>2</time>\n\t</revision>\n</pfsense>"},
	} {
		if a, b := tidy(name, lines[0]), tidy(name, lines[1]); a != b {
			t.Error(name, a, b)
		}
	}
	if got := tidy("ios", "a \x1b[31mred\x00\r\nb\t \n\n"); got != "a [31mred\nb\n" {
		t.Errorf("%q", got)
	}
}

func FuzzRedact(f *testing.F) {
	for _, s := range []string{"enable secret 5 x\n", "<a><password>x</password>", "-----BEGIN X-----\n", "option key 'a\nb", "/snmp community\nset name=x", "\\\n\\\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for name := range kinds {
			redact(name, s)
		}
		// Whatever surrounds it, a line of its own with a password is never left.
		if out := redact("ios", s+"\nenable secret 5 zzqqxx77\n"+s); strings.Contains(out, "zzqqxx77") {
			t.Errorf("%q", out)
		}
	})
}
