package computer

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Everything in here only takes text apart, so it can be tested on any system.

func parseStat(s string) (busy, all uint64) {
	line, _, _ := strings.Cut(s, "\n")
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0
	}
	var idle uint64
	for i, x := range f[1:] {
		if i >= 8 { // guest time is already in user time
			break
		}
		n, err := strconv.ParseUint(x, 10, 64)
		if err != nil {
			return 0, 0
		}
		all += n
		if i == 3 || i == 4 {
			idle += n
		}
	}
	return all - idle, all
}

func parseMeminfo(s string) (used, total, swapUsed, swapTotal uint64) {
	v := map[string]uint64{}
	for _, line := range strings.Split(s, "\n") {
		k, rest, ok := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !ok || len(f) == 0 {
			continue
		}
		if n, err := strconv.ParseUint(f[0], 10, 64); err == nil && n < 1<<44 {
			v[k] = n * 1024
		}
	}
	free, ok := v["MemAvailable"]
	if !ok {
		free = v["MemFree"] + v["Buffers"] + v["Cached"]
	}
	total, swapTotal = v["MemTotal"], v["SwapTotal"]
	return total - min(free, total), total, swapTotal - min(v["SwapFree"], swapTotal), swapTotal
}

type mount struct{ device, path string }

// parseMounts lists what is on a disk: one entry for each, at its shortest path.
func parseMounts(s string) []mount {
	var out []mount
	at := map[string]int{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		device, path, kind := unescape(f[0]), unescape(f[1]), f[2]
		switch kind {
		case "squashfs", "iso9660", "udf", "erofs", "fuse.snapfuse":
			continue // always full
		}
		onDisk := strings.HasPrefix(device, "/dev/") && !strings.HasPrefix(device, "/dev/loop")
		if !onDisk && kind != "zfs" && !(path == "/" && (kind == "overlay" || kind == "btrfs")) {
			continue
		}
		if path == "/etc/resolv.conf" || path == "/etc/hostname" || path == "/etc/hosts" {
			continue // put into a container, one file at a time
		}
		if i, ok := at[device]; ok {
			if len(path) < len(out[i].path) {
				out[i].path = path
			}
			continue
		}
		at[device] = len(out)
		out = append(out, mount{device, path})
	}
	return out
}

var octal = regexp.MustCompile(`\\[0-7]{3}`)

func unescape(s string) string {
	return octal.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.ParseUint(m[1:], 8, 16)
		return string([]byte{byte(n)})
	})
}

// parseRoute finds the default route with the lowest metric in /proc/net/route.
func parseRoute(s string) (gw netip.Addr, dev string, ok bool) {
	best := uint64(1 << 62)
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		raw, err := hex.DecodeString(f[2])
		flags, err2 := strconv.ParseUint(f[3], 16, 32)
		metric, err3 := strconv.ParseUint(f[6], 10, 32)
		if err != nil || err2 != nil || err3 != nil || len(raw) != 4 || flags&1 == 0 || metric >= best {
			continue
		}
		best = metric
		ip := netip.AddrFrom4([4]byte{raw[3], raw[2], raw[1], raw[0]})
		gw, dev, ok = ip, f[0], flags&2 != 0 && !ip.IsUnspecified()
	}
	return
}

func parseNetDev(s, dev string) (in, out uint64, ok bool) {
	for _, line := range strings.Split(s, "\n") {
		name, rest, found := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !found || strings.TrimSpace(name) != dev || len(f) < 9 {
			continue
		}
		a, err := strconv.ParseUint(f[0], 10, 64)
		b, err2 := strconv.ParseUint(f[8], 10, 64)
		return a, b, err == nil && err2 == nil
	}
	return 0, 0, false
}

// parsePid reads /proc/<pid>/stat. The name is in brackets and may contain anything, brackets included.
func parsePid(s string) (name string, ticks, pages uint64, ok bool) {
	a, b := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if a < 0 || b < a {
		return
	}
	f := strings.Fields(s[b+1:])
	if len(f) < 22 {
		return
	}
	u, err := strconv.ParseUint(f[11], 10, 64)
	k, err2 := strconv.ParseUint(f[12], 10, 64)
	p, err3 := strconv.ParseInt(f[21], 10, 64)
	return s[a+1 : b], u + k, uint64(max(p, 0)), err == nil && err2 == nil && err3 == nil
}

func parseOSRelease(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

// parseUnits reads "systemctl show". The blocks come in the order the names were given in.
func parseUnits(s string, names []string) []Service {
	var blocks []map[string]string
	for _, b := range strings.Split(strings.TrimSpace(s), "\n\n") {
		v := map[string]string{}
		for _, line := range strings.Split(b, "\n") {
			if k, x, ok := strings.Cut(line, "="); ok {
				v[k] = strings.TrimSpace(x)
			}
		}
		blocks = append(blocks, v)
	}
	if len(blocks) != len(names) {
		return nil
	}
	var out []Service
	for i, n := range names {
		st := "changing"
		switch b := blocks[i]; {
		case b["LoadState"] == "not-found":
			st = "missing"
		case b["ActiveState"] == "active" || b["ActiveState"] == "reloading":
			st = "running"
		case b["ActiveState"] == "inactive" || b["ActiveState"] == "failed":
			st = "stopped"
		case b["ActiveState"] == "":
			return nil
		}
		out = append(out, Service{n, st})
	}
	return out
}

var rate = regexp.MustCompile(`^([0-9.]+) MBit/s`)

// parseIwLink reads "iw dev wlan0 link".
func parseIwLink(s string) *Wifi {
	w, got := &Wifi{}, false
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		v = strings.TrimSpace(v)
		if !ok {
			continue
		}
		switch k {
		case "SSID":
			w.Name = printable(unhexed(v), 64)
		case "signal":
			if f, err := strconv.ParseFloat(strings.TrimSuffix(v, " dBm"), 64); err == nil {
				w.Signal, got = percent(f), true
			}
		case "rx bitrate":
			if m := rate.FindStringSubmatch(v); m != nil {
				w.Rate, _ = strconv.ParseFloat(m[1], 64)
			}
		}
	}
	if !got {
		return nil
	}
	return w
}

var escaped = regexp.MustCompile(`\\x[0-9a-f]{2}`)

func unhexed(s string) string {
	return escaped.ReplaceAllStringFunc(s, func(m string) string {
		b, _ := hex.DecodeString(m[2:])
		return string(b)
	})
}

// parseWireless reads /proc/net/wireless, which older systems without iw have.
func parseWireless(s, dev string) *Wifi {
	for _, line := range strings.Split(s, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		f := strings.Fields(rest)
		if !ok || strings.TrimSpace(name) != dev || len(f) < 3 {
			continue
		}
		if v, err := strconv.ParseFloat(strings.TrimSuffix(f[2], "."), 64); err == nil && v < 0 {
			return &Wifi{Signal: percent(v)}
		}
	}
	return nil
}

// parseNetsh reads "netsh wlan show interfaces". Windows translates most labels, but not SSID, and the received power is
// the only percentage in there.
func parseNetsh(s string) *Wifi {
	w, got := &Wifi{}, false
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		k, v, ok := strings.Cut(line, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !ok {
			continue
		}
		if k == "SSID" && w.Name == "" {
			w.Name = printable(v, 64)
		}
		if n, found := strings.CutSuffix(v, "%"); found && !got {
			if p, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && p >= 0 && p <= 100 {
				w.Signal, got = p, true
			}
		}
		if strings.Contains(k, "(Mbps)") && w.Rate == 0 { // the first one is for receiving
			w.Rate, _ = strconv.ParseFloat(strings.ReplaceAll(v, ",", "."), 64)
		}
	}
	if !got {
		return nil
	}
	return w
}

// addr4 is an IPv4 address the way Windows hands it out: the bytes in order, read as one little-endian number.
func addr4(n uint32) netip.Addr {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b)
}

// windowsName is what people call it. Windows 11 still says it is 10.0.
func windowsName(major, minor, build uint32, server bool) string {
	switch {
	case server && build >= 26100:
		return "Windows Server 2025"
	case server && build >= 20348:
		return "Windows Server 2022"
	case server && build >= 17763:
		return "Windows Server 2019"
	case server && build >= 14393 && major == 10:
		return "Windows Server 2016"
	case server:
		return "Windows Server"
	case major == 10 && build >= 22000:
		return "Windows 11"
	case major == 10:
		return "Windows 10"
	}
	return "Windows " + strconv.Itoa(int(major)) + "." + strconv.Itoa(int(minor))
}
