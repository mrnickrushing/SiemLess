// Package config loads the agent's local configuration. Everything that decides
// what the agent reads or runs lives here, on the host, never in server responses.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"

	"github.com/mrnickrushing/siemless/agent/internal/computer"
	"github.com/mrnickrushing/siemless/agent/internal/devconf"
	"github.com/mrnickrushing/siemless/agent/internal/flow"
	"github.com/mrnickrushing/siemless/agent/internal/netscan"
	"github.com/mrnickrushing/siemless/agent/internal/remote"
	"github.com/mrnickrushing/siemless/agent/internal/snmp"
)

// MaxSNMP bounds how many devices are read over SNMP.
const MaxSNMP = 50

// MaxConfigs bounds how many configurations are backed up.
const MaxConfigs = 50

type Config struct {
	// Server is the SiemLess base URL, e.g. https://siemless.example.com
	Server string `json:"server"`
	// CAFile optionally pins a private CA for the server certificate. TLS is always verified.
	CAFile string `json:"ca_file,omitempty"`
	// StateFile holds the enrolment token, log offsets and the FIM baseline (mode 0600).
	StateFile string `json:"state_file"`
	// LogPaths are tailed and shipped to POST /api/v1/ingest/lines.
	LogPaths []string `json:"log_paths"`
	// FIMPaths are hashed every FIMIntervalSec; changes become log_type=fim events.
	FIMPaths       []string `json:"fim_paths"`
	FIMIntervalSec int      `json:"fim_interval_sec"`
	PollSec        int      `json:"poll_sec"`
	// AllowAtomic lets the server run tests from the built-in atomic catalog (lab hosts only).
	AllowAtomic bool   `json:"allow_atomic"`
	LogSource   string `json:"log_source"`
	// Networks turns on network discovery and monitoring for these private networks, and for nothing else. An entry can
	// name the router that has to be there: see netscan.Network.
	Networks []netscan.Network `json:"networks,omitempty"`
	// InternetTargets (host:port) tell whether the internet connection works. Only used with Networks.
	InternetTargets []string `json:"internet_targets,omitempty"`
	// SNMP says which devices in Networks to read, and how. It never leaves this host.
	SNMP []snmp.Credential `json:"snmp,omitempty"`
	// Flows makes the agent listen for traffic summaries from routers and switches in Networks.
	Flows *flow.Config `json:"flows,omitempty"`
	// Configs says whose configuration to back up over SSH. It never leaves this host.
	Configs []devconf.Device `json:"configs,omitempty"`
	// BackupDir holds complete configurations, secrets included. By default it is next to StateFile.
	BackupDir string `json:"backup_dir,omitempty"`
	// Computer turns on reading this machine's own health.
	Computer *computer.Config `json:"computer,omitempty"`
	// WiFi lets people who may use tools see the Wi-Fi routers this computer has in reach, which tells where it is.
	WiFi bool `json:"wifi,omitempty"`
	// DNSLogs are logs of a DNS server on this machine. Cloud apps that devices in Networks use are recognized in them.
	DNSLogs []string `json:"dns_logs,omitempty"`
	// Remote says what may be done to and through this machine from afar, and who approves it. The server has no say.
	Remote *remote.Config `json:"remote,omitempty"`
}

func Defaults() Config {
	c := Config{FIMIntervalSec: 300, PollSec: 15, LogSource: "siemless-agent",
		InternetTargets: []string{"1.1.1.1:443", "8.8.8.8:443"}}
	switch runtime.GOOS {
	case "windows":
		c.StateFile = `C:\ProgramData\SiemLess\agent-state.json`
		c.FIMPaths = []string{`C:\Windows\System32\drivers\etc\hosts`, `C:\Windows\System32\GroupPolicy`}
	default:
		c.StateFile = "/var/lib/siemless-agent/state.json"
		c.LogPaths = []string{"/var/log/auth.log", "/var/log/secure", "/var/log/audit/audit.log", "/var/log/syslog"}
		c.FIMPaths = []string{"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d",
			"/etc/ssh/sshd_config", "/root/.ssh/authorized_keys", "/etc/crontab", "/etc/cron.d", "/etc/ld.so.preload"}
	}
	return c
}

// Load reads a JSON config over the defaults.
func Load(path string) (Config, error) {
	c := Defaults()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return c, err
		}
		if err == nil {
			if err := json.Unmarshal(data, &c); err != nil {
				return c, fmt.Errorf("%s: %w", path, err)
			}
			if err := private(path, c); err != nil {
				return c, err
			}
		}
	}
	return c, c.Validate()
}

func (c Config) Validate() error {
	u, err := url.Parse(c.Server)
	if err != nil || u.Host == "" {
		return fmt.Errorf("server must be a URL like https://siemless.example.com (got %q)", c.Server)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost")) {
		return fmt.Errorf("server must use https (plain http is allowed only for localhost testing)")
	}
	if c.PollSec < 5 || c.FIMIntervalSec < 30 {
		return fmt.Errorf("poll_sec must be >= 5 and fim_interval_sec >= 30")
	}
	if len(c.Networks) > 16 {
		return fmt.Errorf("at most 16 networks")
	}
	if len(c.InternetTargets) > 8 {
		return fmt.Errorf("at most 8 internet_targets")
	}
	allow, home, err := netscan.ParseNetworks(c.Networks)
	if err != nil {
		return err
	}
	seen := map[netip.Addr]bool{}
	for _, cred := range c.SNMP {
		if err := cred.Validate(); err != nil {
			return err
		}
		if len(cred.Devices) == 0 {
			return errors.New("snmp: list the devices a credential is for")
		}
		for _, d := range cred.Devices {
			ip, err := allow.Address(d)
			if err != nil {
				return fmt.Errorf("snmp: %w", err)
			}
			if seen[ip] {
				return fmt.Errorf("snmp: %s is listed twice", ip)
			}
			seen[ip] = true
		}
	}
	if len(seen) > MaxSNMP {
		return fmt.Errorf("snmp: at most %d devices", MaxSNMP)
	}
	if c.Flows != nil {
		if err := c.Flows.Validate(allow); err != nil {
			return err
		}
	}
	backed := map[string]bool{}
	for _, d := range c.Configs {
		if err := d.Validate(allow); err != nil {
			return err
		}
		if backed[d.Address] {
			return fmt.Errorf("configs: %s is listed twice", d.Address)
		}
		backed[d.Address] = true
	}
	if len(backed) > MaxConfigs {
		return fmt.Errorf("configs: at most %d devices", MaxConfigs)
	}
	if c.BackupDir != "" && !filepath.IsAbs(c.BackupDir) {
		return errors.New("backup_dir is a full path")
	}
	if c.Computer != nil {
		if err := c.Computer.Validate(); err != nil {
			return err
		}
	}
	if c.Remote != nil {
		if err := c.Remote.Validate(allow); err != nil {
			return err
		}
	}
	if len(c.DNSLogs) > 4 {
		return errors.New("dns_logs: at most 4 files")
	}
	if len(c.DNSLogs) > 0 && home.Guarded() {
		return errors.New("dns_logs: a log says nothing about where its lines are from, so no network may have a router to check")
	}
	for _, p := range c.DNSLogs {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("dns_logs: %q is not a full path", p)
		}
		if len(allow) == 0 {
			return errors.New("dns_logs: list the networks whose devices it is about")
		}
	}
	return nil
}

// Backups is where complete configurations are kept.
func (c Config) Backups() string {
	if c.BackupDir != "" {
		return c.BackupDir
	}
	return filepath.Join(filepath.Dir(c.StateFile), "configs")
}

// private refuses a config that holds credentials and that every user of this host can read, and one that others can
// write if it allows remote control: whoever writes it decides what may be done.
func private(path string, c Config) error {
	secrets := len(c.SNMP) > 0 || c.Remote != nil && c.Remote.HasSecrets()
	if runtime.GOOS == "windows" || !secrets && c.Remote == nil {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if c.Remote != nil && !ours(info) {
		return fmt.Errorf("%s allows remote control and belongs to another user: make it belong to the user the agent runs as", path)
	}
	if c.Remote != nil && info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s allows remote control and can be changed by others: run chmod 600 %s", path, path)
	}
	if secrets && info.Mode().Perm()&0o007 != 0 {
		return fmt.Errorf("%s holds credentials and is open to every user: run chmod 600 %s", path, path)
	}
	return nil
}
