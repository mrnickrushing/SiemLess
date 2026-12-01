package netscan

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func allow(t *testing.T, cidrs ...string) Allow {
	t.Helper()
	a, err := ParseAllow(cidrs)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// loopback is not something the config accepts; tests reach their own listeners through it.
var loopback = Allow{netip.MustParsePrefix("127.0.0.0/30")}

func TestOnlySmallPrivateNetworksAreAccepted(t *testing.T) {
	for _, bad := range []string{"8.8.8.0/24", "127.0.0.0/24", "169.254.169.254/32", "0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/15",
		"172.32.0.0/24", "100.64.0.0/24", "224.0.0.0/24", "fd00::/120", "::ffff:10.0.0.0/120", "192.168.1.1", "", "x"} {
		if _, err := ParseAllow([]string{bad}); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	a := allow(t, "192.168.1.7/24", "10.1.0.0/20")
	if a.Strings()[0] != "192.168.1.0/24" {
		t.Fatal(a.Strings())
	}
}

func TestNothingOutsideTheListIsContacted(t *testing.T) {
	a, ctx := allow(t, "192.168.1.0/24"), context.Background()
	for _, bad := range []string{"192.168.2.1", "8.8.8.8", "127.0.0.1", "169.254.169.254", "::1", "nonsense"} {
		if _, _, err := Check(ctx, a, nil, bad, 80); err == nil {
			t.Errorf("checked %s", bad)
		}
		for _, tool := range []string{"ping", "port"} {
			if _, err := Tool(ctx, a, nil, tool, bad, []int{80}); err == nil {
				t.Errorf("%s ran against %s", tool, bad)
			}
		}
	}
	for _, bad := range []string{"192.168.0.0/23", "0.0.0.0/0", "192.168.2.0/24", "127.0.0.1/32", "x"} {
		if _, err := Scan(ctx, a, nil, bad, nil, nil); err == nil {
			t.Errorf("scanned %s", bad)
		}
	}
	// A name that resolves to somewhere else is not a way around the list.
	if _, err := Tool(ctx, a, nil, "port", "localhost", []int{80}); err == nil {
		t.Error("reached localhost by name")
	}
	if _, err := Scan(ctx, nil, nil, "192.168.1.0/24", nil, nil); err == nil {
		t.Error("an empty list allowed a scan")
	}
}

func TestToolInputIsBounded(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{"", "-n", "a b", "a;b", "$(x)", strings.Repeat("a", 300)} {
		if _, err := Tool(ctx, loopback, nil, "dns", bad, nil); err == nil || !strings.Contains(err.Error(), "not an address") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := Tool(ctx, loopback, nil, "shell", "127.0.0.1", nil); err == nil {
		t.Error("unknown tool ran")
	}
	for _, ports := range [][]int{{}, {0}, {65536}, make([]int, 40)} {
		if _, err := Tool(ctx, loopback, nil, "port", "127.0.0.1", ports); err == nil {
			t.Errorf("ports %v accepted", ports)
		}
	}
}

func TestPortsAndScanFindAListener(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	open := l.Addr().(*net.TCPAddr).Port
	ctx := context.Background()
	r, err := Tool(ctx, loopback, nil, "port", "127.0.0.1", []int{open, 1})
	if err != nil || r["ports"].(map[string]string)["1"] != "closed" {
		t.Fatal(r, err)
	}
	if up, _, err := Check(ctx, loopback, nil, "127.0.0.1", open); !up || err != nil {
		t.Fatal(up, err)
	}
	if up, _, _ := Check(ctx, loopback, nil, "127.0.0.1", 1); up {
		t.Fatal("a closed service counted as up")
	}
	hosts, err := Scan(ctx, loopback, nil, "127.0.0.1/32", []int{open, 1}, nil)
	if err != nil || len(hosts) != 1 || len(hosts[0].Ports) != 1 || hosts[0].Ports[0] != open {
		t.Fatal(hosts, err)
	}
}

func TestHosts(t *testing.T) {
	for cidr, n := range map[string]int{"10.0.0.0/24": 254, "10.0.0.0/30": 2, "10.0.0.0/31": 2, "10.0.0.5/32": 1} {
		if got := Hosts(netip.MustParsePrefix(cidr)); len(got) != n {
			t.Errorf("%s: %d hosts", cidr, len(got))
		}
	}
}

func TestParsers(t *testing.T) {
	m := parseProcARP("IP address HW type Flags HW address Mask Device\n" +
		"192.168.1.1 0x1 0x2 a4:2b:b0:11:22:33 * eth0\n192.168.1.9 0x1 0x0 00:00:00:00:00:00 * eth0\n" +
		"192.168.1.8 0x1 0x0 a4:2b:b0:11:22:34 * eth0\n192.168.1.7 0x1 0x6 a4:2b:b0:11:22:35 * eth0\n")
	if len(m) != 2 || m["192.168.1.1"] != "a4:2b:b0:11:22:33" || m["192.168.1.7"] == "" {
		t.Error(m)
	}
	m = parseArpA("Interface: 192.168.1.5 --- 0x4\r\n  Internet Address      Physical Address      Type\r\n" +
		"  192.168.1.1           a4-2b-b0-11-22-33     dynamic\r\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\r\n")
	if len(m) != 1 || m["192.168.1.1"] != "a4:2b:b0:11:22:33" {
		t.Error(m)
	}
	e := echo(7, 9)
	reply := append([]byte{0}, e[1:]...)
	if !isReply(reply, 7, 9) || isReply(reply, 7, 8) || isReply(e, 7, 9) || isReply(nil, 7, 9) ||
		!isReply(append(append([]byte{0x45}, make([]byte, 19)...), reply...), 7, 9) {
		t.Error("echo replies are not told apart")
	}
}
