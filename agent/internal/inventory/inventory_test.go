package inventory

import "testing"

func TestParseTabbed(t *testing.T) {
	pkgs := ParseTabbed("openssl\t3.0.13-0ubuntu3\r\nbash\t5.2.21\n\nbash\t5.2.21\nnoversion\n")
	if len(pkgs) != 3 || pkgs[0].Name != "openssl" || pkgs[0].Version != "3.0.13-0ubuntu3" || pkgs[2].Version != "" {
		t.Fatalf("%+v", pkgs)
	}
}
