package netscan

import (
	"net"
	"strconv"
	"testing"
)

func TestTheKernelCountsChanges(t *testing.T) {
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) == 0 {
		t.Skip("no interfaces")
	}
	for _, i := range ifs {
		if _, err := strconv.ParseUint(changes(i.Index), 10, 32); err != nil {
			t.Errorf("%s: %v", i.Name, err)
		}
	}
	if changes(1<<30) != "" {
		t.Error("an interface that is not there")
	}
}
