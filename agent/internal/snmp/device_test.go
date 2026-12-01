package snmp

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// device answers v2c GET and GETBULK from a list of "oid = kind value", as snmpwalk -On prints them, roughly.
func device(t *testing.T, objects string) Credential {
	t.Helper()
	type obj struct {
		oid OID
		val []byte
	}
	var objs []obj
	for _, line := range strings.Split(strings.TrimSpace(objects), "\n") {
		f := strings.SplitN(strings.TrimSpace(line), " ", 3)
		if len(f) < 3 {
			continue
		}
		num, _ := strconv.ParseInt(f[2], 10, 64)
		var v []byte
		switch f[1] {
		case "s":
			v = tlv(tOctets, []byte(f[2]))
		case "x":
			v = tlv(tOctets, unhex(strings.ReplaceAll(f[2], ":", "")))
		case "o":
			v = encodeOID(Parse(f[2]))
		case "i":
			v = integer(num)
		case "g", "c", "t", "l":
			v = integer(num)
			v[0] = map[string]byte{"g": tGauge, "c": tCounter, "t": tTicks, "l": tC64}[f[1]]
		default:
			t.Fatal(line)
		}
		objs = append(objs, obj{Parse(f[0]), v})
	}
	sort.Slice(objs, func(i, j int) bool { return objs[i].oid.less(objs[j].oid) })
	ip, port := fake(t, func(msg []byte) []byte {
		b, _, _ := want(msg, tSeq)
		_, b, _ = wantInt(b)
		com, b, _ := want(b, tOctets)
		kind, b, _, _ := next(b)
		id, b, _ := wantInt(b)
		_, b, _ = wantInt(b)
		reps, b, _ := wantInt(b)
		list, _, _ := want(b, tSeq)
		if string(com) != "c" {
			return nil
		}
		var out [][]byte
		for len(list) > 0 {
			var item, o []byte
			item, list, _ = want(list, tSeq)
			o, _, _ = want(item, tOID)
			oid, _ := decodeOID(o)
			if kind == pGet {
				v := []byte{tNoInst, 0}
				for _, x := range objs {
					if x.oid.String() == oid.String() {
						v = x.val
					}
				}
				out = append(out, tlv(tSeq, encodeOID(oid), v))
				continue
			}
			n := int64(0)
			for _, x := range objs {
				if oid.less(x.oid) && n < reps {
					out = append(out, tlv(tSeq, encodeOID(x.oid), x.val))
					n++
				}
			}
			if n == 0 {
				out = append(out, tlv(tSeq, encodeOID(oid), []byte{tEnd, 0}))
			}
		}
		return reply(id, "c", out...)
	})
	if ip.String() != "127.0.0.1" {
		t.Fatal(ip)
	}
	return Credential{Community: "c", Port: port}
}

const aSwitch = `
1.3.6.1.2.1.1.1.0 s Cisco IOS Software, Version 15.2(7)E3
1.3.6.1.2.1.1.2.0 o 1.3.6.1.4.1.9.1.1208
1.3.6.1.2.1.1.3.0 t 360000
1.3.6.1.2.1.1.5.0 s sw1
1.3.6.1.2.1.1.7.0 i 6
1.3.6.1.4.1.9.9.109.1.1.1.1.7.1 g 12
1.3.6.1.4.1.9.9.48.1.1.1.5.1 g 300
1.3.6.1.4.1.9.9.48.1.1.1.6.1 g 700
1.3.6.1.2.1.47.1.1.1.1.5.1 i 11
1.3.6.1.2.1.47.1.1.1.1.5.2 i 3
1.3.6.1.2.1.47.1.1.1.1.10.2 s 15.2(7)E3
1.3.6.1.2.1.47.1.1.1.1.11.2 s FOC123
1.3.6.1.2.1.47.1.1.1.1.13.2 s WS-C2960X
1.3.6.1.2.1.2.2.1.2.10101 s GigabitEthernet1/0/1
1.3.6.1.2.1.2.2.1.2.10102 s GigabitEthernet1/0/2
1.3.6.1.2.1.2.2.1.2.10103 s Loopback0
1.3.6.1.2.1.2.2.1.2.10104 s Null0
1.3.6.1.2.1.2.2.1.3.10103 i 24
1.3.6.1.2.1.2.2.1.3.10104 i 1
1.3.6.1.2.1.2.2.1.3.10101 i 6
1.3.6.1.2.1.2.2.1.6.10101 x 00:11:22:33:44:01
1.3.6.1.2.1.2.2.1.7.10101 i 1
1.3.6.1.2.1.2.2.1.7.10102 i 1
1.3.6.1.2.1.2.2.1.8.10101 i 1
1.3.6.1.2.1.2.2.1.8.10102 i 2
1.3.6.1.2.1.31.1.1.1.1.10101 s Gi1/0/1
1.3.6.1.2.1.31.1.1.1.1.10102 s Gi1/0/2
1.3.6.1.2.1.31.1.1.1.6.10101 l 5000
1.3.6.1.2.1.31.1.1.1.10.10101 l 6000
1.3.6.1.2.1.31.1.1.1.15.10101 g 1000
1.3.6.1.2.1.31.1.1.1.18.10101 s uplink
1.0.8802.1.1.2.1.3.7.1.3.1 s Gi1/0/1
1.0.8802.1.1.2.1.4.1.1.4.0.1.7 i 4
1.0.8802.1.1.2.1.4.1.1.5.0.1.7 x a4:2b:b0:01:02:03
1.0.8802.1.1.2.1.4.1.1.6.0.1.7 i 5
1.0.8802.1.1.2.1.4.1.1.7.0.1.7 s ether2
1.0.8802.1.1.2.1.4.1.1.9.0.1.7 s router
1.0.8802.1.1.2.1.4.2.1.3.0.1.7.1.4.192.168.1.1 i 2
1.3.6.1.4.1.9.9.23.1.2.1.1.4.10102.1 x c0:a8:01:05
1.3.6.1.4.1.9.9.23.1.2.1.1.6.10102.1 s ap1.lan
1.3.6.1.4.1.9.9.23.1.2.1.1.7.10102.1 s eth0
1.3.6.1.2.1.17.1.4.1.2.1 i 10101
1.3.6.1.2.1.17.1.4.1.2.2 i 10102
1.3.6.1.2.1.17.4.3.1.2.164.43.176.1.2.3 i 1
1.3.6.1.2.1.17.4.3.1.2.0.17.34.51.68.1 i 2
1.3.6.1.2.1.17.4.3.1.2.164.43.176.9.9.9 i 2
1.3.6.1.2.1.17.4.3.1.2.164.43.176.9.9.8 i 77
`

func TestCollectASwitch(t *testing.T) {
	c := device(t, aSwitch)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, err := Dial(ctx, addr("127.0.0.1"), c, always)
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.Collect(ctx, nil, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if h.Name != "sw1" || h.ObjectID != "1.3.6.1.4.1.9.1.1208" || h.Uptime != 3600 || h.Model != "WS-C2960X" ||
		h.Firmware != "15.2(7)E3" || h.Serial != "FOC123" || h.CPU == nil || *h.CPU != 12 || *h.MemUsed != 300 || *h.MemTotal != 1000 {
		t.Errorf("%+v", h)
	}
	if got := fmt.Sprintf("%+v", h.Ports); len(h.Ports) != 2 || h.Ports[0].Name != "Gi1/0/1" || h.Ports[0].Speed != 1e9 ||
		!h.Ports[0].Up || h.Ports[1].Up || !h.Ports[1].Enabled || h.Ports[0].Alias != "uplink" || h.Ports[0].MAC != "00:11:22:33:44:01" {
		t.Error(got)
	}
	want := []Neighbour{{Port: 10101, Protocol: "lldp", Name: "router", MAC: "a4:2b:b0:01:02:03", IP: "192.168.1.1", RemotePort: "ether2"},
		{Port: 10102, Protocol: "cdp", Name: "ap1.lan", IP: "192.168.1.5", RemotePort: "eth0"}}
	if fmt.Sprint(h.Neighbours) != fmt.Sprint(want) {
		t.Error(h.Neighbours)
	}
	// Its own address and a port that does not exist are left out.
	if fmt.Sprint(h.Learned) != "[{10101 a4:2b:b0:01:02:03} {10102 a4:2b:b0:09:09:09}]" &&
		fmt.Sprint(h.Learned) != "[{10102 a4:2b:b0:09:09:09} {10101 a4:2b:b0:01:02:03}]" {
		t.Error(h.Learned)
	}
}

func TestADeviceThatStopsHalfwayIsAnError(t *testing.T) {
	c := device(t, aSwitch)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s, _ := Dial(ctx, addr("127.0.0.1"), c, always)
	ctx2, stop := context.WithCancel(ctx)
	if _, err := s.Get(ctx2, oName); err != nil {
		t.Fatal(err)
	}
	stop()
	if h, err := s.Collect(ctx2, nil, 0, true); err == nil {
		t.Error(h)
	}
}
