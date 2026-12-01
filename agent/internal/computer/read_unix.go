//go:build !windows

package computer

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func text(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func (r *Reader) measure(out *Report) (counters, map[int]uint64) {
	c := counters{at: time.Now(), procs: map[int]uint64{}, procsNames: map[int]string{}}
	out.Cores = runtime.NumCPU()
	out.OS = printable(parseOSRelease(text("/etc/os-release")), 100)
	if f := strings.Fields(text("/proc/uptime")); len(f) > 0 {
		up, _ := strconv.ParseFloat(f[0], 64)
		out.Uptime = int64(up)
	}
	c.busy, c.all = parseStat(text("/proc/stat"))
	out.MemUsed, out.MemTotal, out.SwapUsed, out.SwapTotal = parseMeminfo(text("/proc/meminfo"))
	for _, m := range parseMounts(text("/proc/self/mounts")) {
		var s syscall.Statfs_t
		if syscall.Statfs(m.path, &s) != nil || s.Blocks == 0 {
			continue
		}
		// Like df: what is kept back for root is not free for anybody else.
		used := (s.Blocks - s.Bfree) * uint64(s.Bsize)
		out.Disks = append(out.Disks, Disk{m.path, used, used + s.Bavail*uint64(s.Bsize)})
	}
	if _, dev, _ := route(); dev != "" {
		if in, sent, ok := parseNetDev(text("/proc/net/dev"), dev); ok {
			c.ifIndex, c.in, c.out = dev, in, sent
		}
	}
	mem := map[int]uint64{}
	if r.cfg.Processes {
		dirs, _ := filepath.Glob("/proc/[0-9]*")
		for _, d := range dirs {
			pid, err := strconv.Atoi(filepath.Base(d))
			if err != nil {
				continue
			}
			if name, ticks, pages, ok := parsePid(text(d + "/stat")); ok {
				c.procs[pid], c.procsNames[pid], mem[pid] = ticks, name, pages*uint64(os.Getpagesize())
			}
		}
	}
	return c, mem
}

func route() (netip.Addr, string, bool) { return parseRoute(text("/proc/net/route")) }

func services(ctx context.Context, names []string) []Service {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	units := make([]string, len(names))
	for i, n := range names {
		units[i] = n
		if !strings.Contains(n, ".") {
			units[i] += ".service"
		}
	}
	args := append([]string{"show", "--property=LoadState,ActiveState", "--"}, units...) // no shell, and no options among the names
	b, err := exec.CommandContext(ctx, "systemctl", args...).Output()
	if err != nil {
		return []Service{}
	}
	if got := parseUnits(string(b), names); got != nil {
		return got
	}
	return []Service{}
}

func wifi(ctx context.Context) *Wifi {
	_, dev, _ := route()
	if dev == "" {
		return nil
	}
	if _, err := os.Stat("/sys/class/net/" + filepath.Base(dev) + "/wireless"); err != nil {
		if _, err := os.Stat("/sys/class/net/" + filepath.Base(dev) + "/phy80211"); err != nil {
			return nil // by cable
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if b, err := exec.CommandContext(ctx, "iw", "dev", dev, "link").Output(); err == nil {
		if w := parseIwLink(string(b)); w != nil {
			return w
		}
	}
	return parseWireless(text("/proc/net/wireless"), dev)
}
