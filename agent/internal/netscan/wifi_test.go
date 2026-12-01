package netscan

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestStations(t *testing.T) {
	got := stations(strings.Join([]string{
		` :02\:00\:00\:00\:00\:01:1:2412 MHz:60:WPA2 WPA3:My\: Net\\x`,
		` :02\:00\:00\:00\:00\:02:36:5180 MHz:90::`,
		`*:02\:00\:00\:00\:00\:03:11:2462 MHz:40:WPA1 WPA2:Home`,
		` :02\:00\:00\:00\:00\:01:6:2437 MHz:99:WPA2:twice`,
		` :not a mac:6:2437 MHz:99:WPA2:x`, ` :02\:00\:00\:00\:00\:04:6:2437 MHz:99:WPA2`, `x:y:z`, ``, `\`,
		" :02\\:00\\:00\\:00\\:00\\:05:9999:-5 MHz:500:WPA2:a‮b" + strings.Repeat("z", 60)}, "\n"))
	want := []Station{{"Home", "02:00:00:00:00:03", 11, 2462, 40, "WPA1 WPA2", true}, {"", "02:00:00:00:00:02", 36, 5180, 90, "Open", false},
		{`My: Net\x`, "02:00:00:00:00:01", 1, 2412, 60, "WPA2 WPA3", false}, {"a b" + strings.Repeat("z", 29), "02:00:00:00:00:05", 0, 0, 0, "WPA2", false}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
	var many []string
	for i := 0; i < 500; i++ {
		many = append(many, fmt.Sprintf(` :02\:00\:00\:00\:%02x\:%02x:1:2412 MHz:1:WPA2:x`, i>>8, i&255))
	}
	if n := len(stations(strings.Join(many, "\n"))); n != maxStations {
		t.Error(n)
	}
}
