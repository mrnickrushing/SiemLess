package isolate

import (
	"strings"
	"testing"
)

func TestLinuxPlanAllowsOnlyLoopbackAndServer(t *testing.T) {
	apply, revert := LinuxPlan([]string{"203.0.113.10", "2001:db8::10"}, "443")
	script := apply[1].Stdin
	for _, want := range []string{"policy drop", `iif "lo" accept`, "ip saddr 203.0.113.10 tcp sport 443 accept",
		"ip6 daddr 2001:db8::10 tcp dport 443 accept"} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing %q in\n%s", want, script)
		}
	}
	if apply[0].Argv[1] != "delete" || revert[0].Argv[1] != "delete" {
		t.Fatal("apply must be idempotent and revert must drop the table")
	}
}

func TestWindowsPlanAndUnsupported(t *testing.T) {
	apply, revert := WindowsPlan([]string{"203.0.113.10"}, "443")
	joined := ""
	for _, s := range apply {
		joined += strings.Join(s.Argv, " ") + "\n"
	}
	if !strings.Contains(joined, "blockinbound,blockoutbound") || !strings.Contains(joined, "remoteip=203.0.113.10") {
		t.Fatal(joined)
	}
	if !strings.Contains(strings.Join(revert[0].Argv, " "), "allowoutbound") {
		t.Fatal("revert must restore outbound")
	}
	if _, _, err := Plan("plan9", nil, "443"); err == nil {
		t.Fatal("unsupported OS must error")
	}
}

func TestServerPortNeedsNoDNS(t *testing.T) {
	host, port, err := ServerPort("https://siemless.invalid")
	if err != nil || host != "siemless.invalid" || port != "443" {
		t.Fatalf("got %q %q %v", host, port, err)
	}
	if _, _, err := ServerPort("not a url"); err == nil {
		t.Fatal("want an error for a URL without host")
	}
	ips, port, err := ServerEndpoints("http://10.1.2.3:8000")
	if err != nil || len(ips) != 1 || ips[0] != "10.1.2.3" || port != "8000" {
		t.Fatalf("literal IP: %v %q %v", ips, port, err)
	}
}
