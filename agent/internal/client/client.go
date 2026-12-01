// Package client talks to the SiemLess API. TLS is always verified (optionally
// against a pinned CA); the agent's credential is an endpoint-scoped token that
// can reach only its own endpoints and POST /ingest/lines.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/cloudapps"
	"github.com/mrnickrushing/siemless/agent/internal/computer"
	"github.com/mrnickrushing/siemless/agent/internal/flow"
	"github.com/mrnickrushing/siemless/agent/internal/netscan"
	"github.com/mrnickrushing/siemless/agent/internal/snmp"
)

type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
	// Pinned, when set, replaces DNS for the server: connections go to these IPs
	// (TLS still verifies the server's hostname). Used while the host is isolated.
	pinned []string
	mu     sync.RWMutex
}

// Pin makes the client dial these IPs instead of resolving the server name (nil = resolve normally).
func (c *Client) Pin(ips []string) {
	c.mu.Lock()
	c.pinned = append([]string(nil), ips...)
	c.mu.Unlock()
	if c.HTTP != nil {
		c.HTTP.CloseIdleConnections() // the next request dials under the new rule
	}
}

func (c *Client) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	c.mu.RLock()
	ips := c.pinned
	c.mu.RUnlock()
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	if len(ips) == 0 {
		return d.DialContext(ctx, network, addr)
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var last error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

func New(base, caFile string) (*Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificates", caFile)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	c := &Client{Base: strings.TrimRight(base, "/")}
	tr.DialContext = c.dial
	c.HTTP = &http.Client{Transport: tr, Timeout: 60 * time.Second}
	return c, nil
}

func (c *Client) do(method, path, token, ctype string, body io.Reader, out any) error {
	req, err := http.NewRequest(method, c.Base+"/api/v1"+path, body)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("User-Agent", "siemless-agent")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return &HTTPError{Status: resp.StatusCode, Body: string(data)}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("HTTP %d: %.300s", e.Status, e.Body) }

func (c *Client) json(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	return c.do(method, path, c.Token, "application/json", body, out)
}

type EnrollRequest struct {
	Hostname     string         `json:"hostname"`
	OS           string         `json:"os"`
	OSVersion    string         `json:"os_version,omitempty"`
	Arch         string         `json:"arch"`
	AgentVersion string         `json:"agent_version"`
	IPAddresses  []string       `json:"ip_addresses"`
	Capabilities map[string]any `json:"capabilities"`
	AtomicOptIn  bool           `json:"atomic_opt_in"`
}

type EnrollResponse struct {
	EndpointID  string `json:"endpoint_id"`
	Token       string `json:"token"`
	PollSeconds int    `json:"poll_seconds"`
}

func (c *Client) Enroll(enrollToken string, req EnrollRequest) (EnrollResponse, error) {
	var out EnrollResponse
	data, _ := json.Marshal(req)
	err := c.do("POST", "/endpoints/enroll", enrollToken, "application/json", bytes.NewReader(data), &out)
	return out, err
}

type Heartbeat struct {
	AgentVersion string         `json:"agent_version"`
	OSVersion    string         `json:"os_version,omitempty"`
	IPAddresses  []string       `json:"ip_addresses"`
	Isolated     bool           `json:"isolated"`
	Capabilities map[string]any `json:"capabilities"`
	Stats        map[string]any `json:"stats"`
}

func (c *Client) Heartbeat(h Heartbeat) error {
	return c.json("POST", "/endpoints/self/heartbeat", h, nil)
}

type Command struct {
	ID     string         `json:"id"`
	Kind   string         `json:"kind"`
	Params map[string]any `json:"params"`
}

func (c *Client) Commands() ([]Command, error) {
	var out []Command
	err := c.json("GET", "/endpoints/self/commands", nil, &out)
	return out, err
}

type Result struct {
	OK      bool           `json:"ok"`
	Output  string         `json:"output"`
	Details map[string]any `json:"details,omitempty"`
}

func (c *Client) Report(id string, r Result) error {
	return c.json("POST", "/endpoints/self/commands/"+url.PathEscape(id)+"/result", r, nil)
}

// NetworkReport is what a probe tells the server every round, and NetworkPlan what it should watch next.
type NetworkReport struct {
	Networks []string      `json:"networks"`
	Internet *Internet     `json:"internet,omitempty"`
	Checks   []CheckResult `json:"checks"`
}

type Internet struct {
	Up        bool     `json:"up"`
	LatencyMS float64  `json:"latency_ms"`
	Outages   []Outage `json:"outages"`
}

type Outage struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type CheckResult struct {
	ID        string  `json:"id"`
	Up        bool    `json:"up"`
	LatencyMS float64 `json:"latency_ms"`
}

type NetworkPlan struct {
	Checks []struct {
		ID   string `json:"id"`
		IP   string `json:"ip"`
		Port int    `json:"port"`
	} `json:"checks"`
}

func (c *Client) Network(r NetworkReport) (NetworkPlan, error) {
	var out NetworkPlan
	err := c.json("POST", "/endpoints/self/network", r, &out)
	return out, err
}

// HealthReport is what one device answered over SNMP, or why it did not.
type HealthReport struct {
	IP     string       `json:"ip"`
	Error  string       `json:"error,omitempty"`
	Health *snmp.Health `json:"health,omitempty"`
}

func (c *Client) Health(r HealthReport) error {
	return c.json("POST", "/endpoints/self/network/health", r, nil)
}

// TrafficReport is what exporters counted since the last one. A report that could not be delivered is sent again, with
// the same ID, so the server can tell.
type TrafficReport struct {
	ID        string        `json:"id"`
	Age       int           `json:"age_s"`   // since the end of what it covers
	Seconds   int           `json:"seconds"` // that it covers
	Peers     bool          `json:"peers"`
	Exporters []flow.Report `json:"exporters"`
}

func (c *Client) Traffic(r TrafficReport) error {
	return c.json("POST", "/endpoints/self/network/traffic", r, nil)
}

// ConfigReport is a device's configuration without its secrets, or why there is none.
type ConfigReport struct {
	IP    string `json:"ip"`
	Type  string `json:"type"`
	Error string `json:"error,omitempty"`
	Text  string `json:"text,omitempty"`
}

func (c *Client) Config(r ConfigReport) error {
	return c.json("POST", "/endpoints/self/network/config", r, nil)
}

func (c *Client) Computer(r computer.Report) error {
	return c.json("POST", "/endpoints/self/computer", r, nil)
}

// Apps reports cloud apps that were used since the last report.
func (c *Client) Apps(uses []cloudapps.Use) error {
	return c.json("POST", "/endpoints/self/apps", map[string]any{"uses": uses}, nil)
}

// ScanUpdate reports progress (Final false) or the outcome of a network scan.
type ScanUpdate struct {
	Scanned int            `json:"scanned"`
	Total   int            `json:"total"`
	Final   bool           `json:"final"`
	Error   string         `json:"error,omitempty"`
	Hosts   []netscan.Host `json:"hosts"`
}

func (c *Client) ScanUpdate(id string, u ScanUpdate) error {
	return c.json("POST", "/endpoints/self/network/scans/"+url.PathEscape(id), u, nil)
}

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

func (c *Client) Inventory(pkgs []Package) error {
	return c.json("POST", "/endpoints/self/inventory", map[string]any{"packages": pkgs}, nil)
}

// Ship sends raw log lines (and agent JSON events) to the shipper endpoint.
func (c *Client) Ship(lines []string, logSource string) error {
	if len(lines) == 0 {
		return nil
	}
	body := strings.Join(lines, "\n") + "\n"
	return c.do("POST", "/ingest/lines?log_source="+url.QueryEscape(logSource), c.Token, "text/plain",
		strings.NewReader(body), nil)
}
