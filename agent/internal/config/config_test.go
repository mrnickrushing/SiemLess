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
