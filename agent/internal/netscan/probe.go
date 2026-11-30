package netscan

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const wsaConnRefused = syscall.Errno(10061)

// connect tries one TCP port. A refusal also proves that something is at the address.
func connect(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (open, alive bool, took time.Duration) {
	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	took = time.Since(start)
	if err == nil {
		c.Close()
		return true, true, took
	}
	return false, errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, wsaConnRefused), took
}

var pingSeq atomic.Uint32

func echo(id, seq uint16) []byte {
	m := make([]byte, 16)
	m[0] = 8
	binary.BigEndian.PutUint16(m[4:], id)
	binary.BigEndian.PutUint16(m[6:], seq)
	var sum uint32
	for i := 0; i < len(m); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(m[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(m[2:], ^uint16(sum))
	return m
}

// isReply recognises the answer to an echo request, with or without the IP header in front of it.
func isReply(b []byte, id, seq uint16) bool {
	if len(b) >= 20 && b[0]>>4 == 4 {
		if n := int(b[0]&15) * 4; n >= 20 && len(b) >= n {
			b = b[n:]
		}
	}
	return len(b) >= 8 && b[0] == 0 && binary.BigEndian.Uint16(b[4:]) == id && binary.BigEndian.Uint16(b[6:]) == seq
}

// errNoICMP means this process may not send pings (it needs root or administrator).
var errNoICMP = errors.New("pings need root or administrator rights")

func ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, bool, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "ip4:icmp", ip.String())
	if err != nil {
		return 0, false, errNoICMP
	}
	defer c.Close()
	id, seq := uint16(os.Getpid()), uint16(pingSeq.Add(1))
	start := time.Now()
	_ = c.SetDeadline(start.Add(timeout))
	if _, err := c.Write(echo(id, seq)); err != nil {
		return 0, false, nil
	}
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		n, err := c.Read(buf)
		if err != nil {
			return 0, false, nil
		}
		if isReply(buf[:n], id, seq) {
			return time.Since(start), true, nil
		}
	}
	return 0, false, nil
}

// poke makes the kernel ask who has this address (ARP), which even a device that drops everything else answers.
func poke(ip netip.Addr) {
	if c, err := net.Dial("udp4", net.JoinHostPort(ip.String(), "9")); err == nil {
		_, _ = c.Write([]byte{0})
		c.Close()
	}
}

// neighbours reads the ARP table: address to MAC.
func neighbours(ctx context.Context) map[string]string {
	if runtime.GOOS == "windows" {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, _ := exec.CommandContext(ctx, "arp", "-a").Output() // fixed arguments
		return parseArpA(string(out))
	}
	data, _ := os.ReadFile("/proc/net/arp")
	return parseProcARP(string(data))
}

func parseProcARP(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		if err == nil && flags&2 != 0 { // complete: the device answered
			if mac := cleanMAC(f[3]); mac != "" {
				out[f[0]] = mac
			}
		}
	}
	return out
}

var arpA = regexp.MustCompile(`(?m)^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s`)

func parseArpA(s string) map[string]string {
	out := map[string]string{}
	for _, m := range arpA.FindAllStringSubmatch(s+"\n", -1) {
		if mac := cleanMAC(m[2]); mac != "" {
			out[m[1]] = mac
		}
	}
	return out
}

func cleanMAC(s string) string {
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 || hw[0]&1 != 0 || hw.String() == "00:00:00:00:00:00" {
		return ""
	}
	return hw.String()
}
