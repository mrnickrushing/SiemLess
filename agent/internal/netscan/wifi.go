package netscan

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Station is a Wi-Fi router in reach.
type Station struct {
	SSID     string `json:"ssid"`
	BSSID    string `json:"bssid"`
	Channel  int    `json:"channel"`
	MHz      int    `json:"mhz"`
	Signal   int    `json:"signal"` // percent
	Security string `json:"security"`
	Joined   bool   `json:"joined"`
}

const maxStations = 200

// Stations is what NetworkManager's own Wi-Fi scans found lately. No scan is started for it.
func Stations(ctx context.Context) ([]Station, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/nmcli", "-t", "-e", "yes", "-f", "IN-USE,BSSID,CHAN,FREQ,SIGNAL,SECURITY,SSID", "device", "wifi", "list", "--rescan", "no")
	cmd.Env = []string{"LC_ALL=C.UTF-8", "PATH=/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("nearby Wi-Fi needs Linux with NetworkManager")
	}
	return stations(string(out)), nil
}

func stations(text string) []Station {
	out, seen := []Station{}, map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		f := fields(line)
		if len(f) != 7 {
			continue
		}
		mac, err := net.ParseMAC(f[1])
		if err != nil || len(mac) != 6 || seen[mac.String()] {
			continue
		}
		seen[mac.String()] = true
		num := func(s string, most int) int {
			n, err := strconv.Atoi(strings.TrimSuffix(s, " MHz"))
			if err != nil || n < 0 || n > most {
				return 0
			}
			return n
		}
		sec := tidy(f[5], 40)
		if sec == "" {
			sec = "Open"
		}
		out = append(out, Station{SSID: tidy(f[6], 32), BSSID: mac.String(), Channel: num(f[2], 233), MHz: num(f[3], 7200), Signal: num(f[4], 100),
			Security: sec, Joined: f[0] == "*"})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Joined != out[j].Joined {
			return out[i].Joined
		}
		return out[i].Signal > out[j].Signal
	})
	return out[:min(len(out), maxStations)]
}

// fields splits a line at its colons. A backslash keeps the character after it.
func fields(line string) []string {
	out, b := []string{}, strings.Builder{}
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '\\' && i+1 < len(line):
			i++
			b.WriteByte(line[i])
		case line[i] == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(line[i])
		}
	}
	return append(out, b.String())
}
