package snmp

import "testing"

func TestTextIsOnePrintableLine(t *testing.T) {
	if s := text([]byte("Cisco\r\nIOS\x00\x1b[31m \xff ok"), 100); s != "Cisco IOS [31m ok" {
		t.Errorf("%q", s)
	}
	if s := text([]byte("ééééé"), 3); s != "ééé" {
		t.Errorf("%q", s)
	}
}

func f(h *Health, i int) (*float64, *uint64) { return h.Ports[i].InBps, h.Ports[i].Errors }

func TestRates(t *testing.T) {
	port := func(in, errs uint64, wide bool) Port {
		return Port{Index: 1, Name: "ge0", Speed: 1e9, in: in, errs: errs, wide: wide, counted: true}
	}
	last := &Health{Uptime: 1000, Ports: []Port{port(1000, 5, true)}}
	h := &Health{Uptime: 1060, Ports: []Port{port(1000+7500, 7, true)}}
	rates(h, last, 60)
	if in, errs := f(h, 0); in == nil || *in != 1000 || errs == nil || *errs != 2 {
		t.Error(in, errs)
	}
	for name, c := range map[string]struct {
		h    *Health
		secs float64
	}{
		"backwards":   {&Health{Uptime: 1060, Ports: []Port{port(10, 7, true)}}, 60},
		"restarted":   {&Health{Uptime: 5, Ports: []Port{port(99999, 7, true)}}, 60},
		"too much":    {&Health{Uptime: 1060, Ports: []Port{port(1<<50, 7, true)}}, 60},
		"other width": {&Health{Uptime: 1060, Ports: []Port{port(99999, 7, false)}}, 60},
		"no time":     {&Health{Uptime: 1060, Ports: []Port{port(99999, 7, true)}}, 0},
		"other port":  {&Health{Uptime: 1060, Ports: []Port{{Index: 1, Name: "ge9", in: 99999, wide: true, counted: true}}}, 60},
	} {
		rates(c.h, last, c.secs)
		if in, _ := f(c.h, 0); in != nil {
			t.Error(name, *in)
		}
	}
	rates(h, nil, 60) // the first poll
}

func TestHardwareAddresses(t *testing.T) {
	if m := macOf(OID{0xa4, 0x2b, 0xb0, 1, 2, 255}); m != "a4:2b:b0:01:02:ff" {
		t.Error(m)
	}
	for _, o := range []OID{{1, 2, 3}, {256, 0, 0, 0, 0, 1}, {0, 0, 0, 0, 0, 0}} {
		if m := macOf(o); m != "" {
			t.Error(m)
		}
	}
}
