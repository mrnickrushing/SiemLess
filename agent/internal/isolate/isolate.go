// Package isolate network-isolates the host: drop everything except loopback and
// the SiemLess server, so the host can still be investigated and released remotely.
package isolate

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

// Step is one command (fixed argv, optional stdin). No shell is ever involved.
type Step struct {
	Argv  []string
	Stdin string
}

// ServerEndpoints resolves the configured SiemLess URL to the IPs and port to keep reachable.
// The agent resolves its own server; the isolate command carries no addresses.
func ServerEndpoints(server string) ([]string, string, error) {
	host, port, err := ServerPort(server)
	if err != nil {
		return nil, "", err
	}
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}, port, nil
	}
	ips, err := net.LookupHost(host)
	if err != nil || len(ips) == 0 {
		return nil, "", fmt.Errorf("cannot resolve %s: %v", host, err)
	}
	return ips, port, nil
}

// ServerPort is the server's host and port from its URL, without any DNS lookup.
func ServerPort(server string) (string, string, error) {
	u, err := url.Parse(server)
	if err != nil {
		return "", "", err
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	if u.Hostname() == "" || port == "" {
		return "", "", fmt.Errorf("server URL %q has no host or port", server)
	}
	return u.Hostname(), port, nil
}

const nftTable = "siemless_isolation"

// LinuxPlan builds an nftables table that drops all traffic except loopback and the server.
func LinuxPlan(serverIPs []string, port string) (apply, revert []Step) {
	var rulesIn, rulesOut []string
	for _, ip := range serverIPs {
		fam := "ip"
		if strings.Contains(ip, ":") {
			fam = "ip6"
		}
		rulesIn = append(rulesIn, fmt.Sprintf("    %s saddr %s tcp sport %s accept", fam, ip, port))
		rulesOut = append(rulesOut, fmt.Sprintf("    %s daddr %s tcp dport %s accept", fam, ip, port))
	}
	script := fmt.Sprintf(`table inet %[1]s {
  chain input {
    type filter hook input priority -200; policy drop;
    iif "lo" accept
%[2]s
  }
  chain output {
    type filter hook output priority -200; policy drop;
    oif "lo" accept
%[3]s
  }
}
`, nftTable, strings.Join(rulesIn, "\n"), strings.Join(rulesOut, "\n"))
	apply = []Step{
		{Argv: []string{"nft", "delete", "table", "inet", nftTable}}, // idempotent: ignore "no such table"
		{Argv: []string{"nft", "-f", "-"}, Stdin: script},
	}
	revert = []Step{{Argv: []string{"nft", "delete", "table", "inet", nftTable}}}
	return apply, revert
}

const winRule = "SiemLess isolation"

// WindowsPlan blocks inbound and outbound on every profile with allow rules for the server.
func WindowsPlan(serverIPs []string, port string) (apply, revert []Step) {
	ips := strings.Join(serverIPs, ",")
	apply = []Step{
		{Argv: []string{"netsh", "advfirewall", "firewall", "delete", "rule", "name=" + winRule}},
		{Argv: []string{"netsh", "advfirewall", "firewall", "add", "rule", "name=" + winRule, "dir=out", "action=allow",
			"protocol=TCP", "remoteip=" + ips, "remoteport=" + port}},
		{Argv: []string{"netsh", "advfirewall", "firewall", "add", "rule", "name=" + winRule, "dir=in", "action=allow",
			"protocol=TCP", "remoteip=" + ips, "remoteport=" + port}},
		{Argv: []string{"netsh", "advfirewall", "set", "allprofiles", "state", "on"}},
		{Argv: []string{"netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"}},
	}
	revert = []Step{
		{Argv: []string{"netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"}},
		{Argv: []string{"netsh", "advfirewall", "firewall", "delete", "rule", "name=" + winRule}},
	}
	return apply, revert
}

// Plan picks the platform's plan.
func Plan(goos string, serverIPs []string, port string) (apply, revert []Step, err error) {
	switch goos {
	case "linux":
		a, r := LinuxPlan(serverIPs, port)
		return a, r, nil
	case "windows":
		a, r := WindowsPlan(serverIPs, port)
		return a, r, nil
	}
	return nil, nil, fmt.Errorf("isolation is not supported on %s", goos)
}

// Run executes steps. The first step of each plan is a best-effort cleanup whose failure is ignored.
func Run(ctx context.Context, steps []Step, ignoreFirst bool) (string, error) {
	var log strings.Builder
	for i, s := range steps {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		cmd := exec.CommandContext(cctx, s.Argv[0], s.Argv[1:]...)
		if s.Stdin != "" {
			cmd.Stdin = strings.NewReader(s.Stdin)
		}
		out, err := cmd.CombinedOutput()
		cancel()
		fmt.Fprintf(&log, "$ %s\n%s", strings.Join(s.Argv, " "), out)
		if err != nil && !(ignoreFirst && i == 0) {
			return log.String(), fmt.Errorf("%s: %w", s.Argv[0], err)
		}
	}
	return log.String(), nil
}
