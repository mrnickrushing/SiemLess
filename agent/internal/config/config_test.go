package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func load(t *testing.T, body string, mode os.FileMode) error {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(p, []byte(`{"server":"https://siem.example","networks":["192.168.1.0/24"],`+body+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	_, err := Load(p)
	return err
}

func TestSNMPConfig(t *testing.T) {
	if err := load(t, `"snmp":[{"devices":["192.168.1.2","192.168.1.3"],"community":"c"}]`, 0o600); err != nil {
		t.Error(err)
	}
	for why, body := range map[string]string{
		"not in this agent's list": `"snmp":[{"devices":["10.0.0.1"],"community":"c"}]`,
		"is not an address":        `"snmp":[{"devices":["192.168.1.0/24"],"community":"c"}]`,
		"list the devices":         `"snmp":[{"community":"c"}]`,
		"listed twice":             `"snmp":[{"devices":["192.168.1.2"],"community":"c"},{"devices":["192.168.1.2"],"community":"d"}]`,
		"community (v2c) or":       `"snmp":[{"devices":["192.168.1.2"]}]`,
	} {
		if err := load(t, body, 0o600); err == nil || !strings.Contains(err.Error(), why) {
			t.Error(why, err)
		}
	}
}

func TestACredentialEveryoneCanReadIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	err := load(t, `"snmp":[{"devices":["192.168.1.2"],"community":"s3cret"}]`, 0o644)
	if err == nil || !strings.Contains(err.Error(), "chmod 600") || strings.Contains(err.Error(), "s3cret") {
		t.Error(err)
	}
	if err := load(t, `"log_source":"x"`, 0o644); err != nil {
		t.Error(err)
	}
}

func TestFlowsAndConfigsStayInsideTheNetworks(t *testing.T) {
	dev := `{"device":"192.168.1.2","type":"ios","user":"u","key":"/k","known_hosts":"/h"}`
	flows := `"flows":{"listen":["192.168.1.5:2055"],"exporters":["192.168.1.1"]}`
	if err := load(t, flows+`,"configs":[`+dev+`]`, 0o600); err != nil && runtime.GOOS != "windows" {
		t.Error(err)
	}
	for why, body := range map[string]string{
		"flows: 8.8.8.8 is not":   strings.Replace(flows, "192.168.1.1\"", "8.8.8.8\"", 1),
		"configs: 10.0.0.1 is":    `"configs":[` + strings.Replace(dev, "192.168.1.2", "10.0.0.1", 1) + `]`,
		"listed twice":            `"configs":[` + dev + `,` + dev + `]`,
		"backup_dir is a full":    `"backup_dir":"x"`,
		"full paths of key":       `"configs":[` + strings.Replace(dev, "/k", "k", 1) + `]`,
		"one to eight exporters":  `"flows":{"listen":["192.168.1.5:2055"]}`,
		"one to four addresses":   `"flows":{}`,
		"not an address with a p": `"flows":{"listen":[":2055"],"exporters":["192.168.1.1"]}`,
	} {
		if err := load(t, body, 0o600); err == nil || !strings.Contains(err.Error(), why) {
			t.Error(why, err)
		}
	}
}

func TestComputerAndDNSLogs(t *testing.T) {
	if err := load(t, `"computer":{"always_on":true,"services":["nginx"],"wifi":true,"apps":true,"processes":true},"dns_logs":["/var/log/pihole/pihole.log"]`, 0o644); err != nil {
		t.Error(err)
	}
	for why, body := range map[string]string{
		"is not the name of a service": `"computer":{"services":["-x"]}`,
		"is a https address":           `"computer":{"speed_url":"http://x.example/f"}`,
		"is not a full path":           `"dns_logs":["pihole.log"]`,
		"at most 4 files":              `"dns_logs":["/a","/b","/c","/d","/e"]`,
		"list the networks":            `"networks":[],"dns_logs":["/a"]`,
	} {
		if err := load(t, body, 0o600); err == nil || !strings.Contains(err.Error(), why) {
			t.Error(why, err)
		}
	}
}

func TestRemoteControlConfig(t *testing.T) {
	made := strings.Repeat("ABCD-", 7) + "ABCD"
	remoteSecret := `"remote":{"approvers":[{"name":"phone","secret":"` + made + `"}],"reboot":true}`
	if err := load(t, remoteSecret, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := load(t, `"remote":{"approvers":[],"reboot":true}`, 0o600); err == nil || !strings.Contains(err.Error(), "approver") {
		t.Error(err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	key := `"remote":{"approvers":[{"name":"laptop","key":"` + strings.Repeat("A", 43) + `="}],"tunnels":["192.168.1.1:443"]}`
	for _, c := range []struct {
		body string
		mode os.FileMode
		why  string
	}{{key, 0o644, ""}, {key, 0o664, "changed by others"}, {key, 0o646, "changed by others"}, {remoteSecret, 0o640, ""}, {remoteSecret, 0o644, "open to every user"}} {
		err := load(t, c.body, c.mode)
		if (err == nil) != (c.why == "") || err != nil && !strings.Contains(err.Error(), c.why) {
			t.Error(c.mode, c.why, err)
		}
	}
}

func TestANetworkWithARouter(t *testing.T) {
	entry := `"networks":[{"network":"10.0.0.0/24","router":"10.0.0.1","mac":"02:00:00:00:00:01"}]`
	if err := load(t, entry, 0o600); (err == nil) != (runtime.GOOS == "linux") {
		t.Error(err)
	}
	if runtime.GOOS != "linux" {
		return
	}
	for why, body := range map[string]string{
		"unknown field":             strings.Replace(entry, "router", "ruoter", 1),
		"needs network, router":     `"networks":[{"network":"10.0.0.0/24"}]`,
		"no network may have a":     entry + `,"dns_logs":["/var/log/dns.log"]`,
		"hardware address":          strings.Replace(entry, "02:00:00:00:00:01", "ff:ff:ff:ff:ff:ff", 1),
		"not a private IPv4 addres": strings.Replace(entry, "10.0.0.1", "8.8.8.8", 1),
	} {
		if err := load(t, body, 0o600); err == nil || !strings.Contains(err.Error(), why) {
			t.Error(why, err)
		}
	}
}
