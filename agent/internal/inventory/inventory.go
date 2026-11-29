// Package inventory lists installed software for the asset inventory.
package inventory

import (
	"bufio"
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
)

// Collect runs the platform's package manager query (fixed argv, no shell).
func Collect(ctx context.Context) ([]client.Package, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	switch runtime.GOOS {
	case "linux":
		if out, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\n").Output(); err == nil {
			return ParseTabbed(string(out)), nil
		}
		out, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n").Output()
		if err != nil {
			return nil, err
		}
		return ParseTabbed(string(out)), nil
	case "windows":
		script := `Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, ` +
			`HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* -ErrorAction SilentlyContinue | ` +
			`Where-Object DisplayName | ForEach-Object { "$($_.DisplayName)` + "`t" + `$($_.DisplayVersion)" }`
		out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output()
		if err != nil {
			return nil, err
		}
		return ParseTabbed(string(out)), nil
	}
	return nil, nil
}

// ParseTabbed parses "name<TAB>version" lines, dropping duplicates and blanks.
func ParseTabbed(text string) []client.Package {
	seen := map[string]bool{}
	var out []client.Package
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line == "" {
			continue
		}
		name, version, _ := strings.Cut(line, "\t")
		name, version = strings.TrimSpace(name), strings.TrimSpace(version)
		if name == "" || seen[name+"\x00"+version] {
			continue
		}
		seen[name+"\x00"+version] = true
		out = append(out, client.Package{Name: name, Version: version})
	}
	return out
}
