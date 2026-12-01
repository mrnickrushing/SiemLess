package computer

import (
	"context"
	"testing"
)

func TestWindowsItself(t *testing.T) {
	if ip, dev, ok := route(); ok {
		in, out, counted := octets(dev)
		if !counted || in == 0 || out == 0 {
			t.Error(dev, in, out, counted)
		}
		t.Log(ip, dev, in, out)
	} else {
		t.Log("no route")
	}
	got := services(context.Background(), []string{"PlugPlay", "no such service"})
	if len(got) != 2 || got[0].State != "running" || got[1].State != "missing" {
		t.Error(got)
	}
	t.Log(version())
}
