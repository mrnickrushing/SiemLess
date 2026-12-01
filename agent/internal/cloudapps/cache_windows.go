package cloudapps

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// CanReadCache says whether this system keeps the names it looked up where they can be read.
const CanReadCache = true

// Cache lists the names this computer looked up recently (fixed arguments).
func Cache(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
		"Get-DnsClientCache | ForEach-Object { $_.Entry }").Output()
	return strings.Split(string(out), "\n"), err
}
