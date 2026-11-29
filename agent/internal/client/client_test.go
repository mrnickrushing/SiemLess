package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEnrollShipAndCommands(t *testing.T) {
	var shipped string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch {
		case r.URL.Path == "/api/v1/endpoints/enroll" && auth == "Bearer enroll-tok":
			json.NewEncoder(w).Encode(EnrollResponse{EndpointID: "e1", Token: "sle_x", PollSeconds: 15})
		case r.URL.Path == "/api/v1/ingest/lines" && auth == "Bearer sle_x":
			b, _ := io.ReadAll(r.Body)
			shipped = r.URL.Query().Get("log_source") + "|" + string(b)
			w.Write([]byte(`{"stored":2}`))
		case r.URL.Path == "/api/v1/endpoints/self/commands" && auth == "Bearer sle_x":
			w.Write([]byte(`[{"id":"c1","kind":"inventory","params":{}}]`))
		default:
			w.WriteHeader(401)
			w.Write([]byte(`{"detail":"nope"}`))
		}
	}))
	defer srv.Close()
	c, _ := New(srv.URL, "")
	resp, err := c.Enroll("enroll-tok", EnrollRequest{Hostname: "h", OS: "linux"})
	if err != nil || resp.Token != "sle_x" {
		t.Fatalf("enroll: %v %+v", err, resp)
	}
	c.Token = resp.Token
	if err := c.Ship([]string{"a", "b"}, "siemless-agent"); err != nil || shipped != "siemless-agent|a\nb\n" {
		t.Fatalf("ship: %v %q", err, shipped)
	}
	cmds, err := c.Commands()
	if err != nil || len(cmds) != 1 || cmds[0].Kind != "inventory" {
		t.Fatalf("commands: %v %+v", err, cmds)
	}
	c.Token = "revoked"
	err = c.Heartbeat(Heartbeat{})
	if he, ok := err.(*HTTPError); !ok || he.Status != 401 || !strings.Contains(he.Body, "nope") {
		t.Fatalf("401 not surfaced: %v", err)
	}
}
