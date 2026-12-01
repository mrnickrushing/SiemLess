// siemless-agent: the SiemLess endpoint agent.
//
//	siemless-agent -config /etc/siemless/agent.json -enroll-token <enroll-scoped token>   # first run
//	siemless-agent -config /etc/siemless/agent.json                                       # afterwards
//
// It ships log files and file-integrity events to SiemLess, reports installed
// software, and carries out a fixed set of commands: isolate / unisolate the
// host, refresh inventory, (only with --allow-atomic) run a purple-team test from
// its built-in catalog, and look at the networks listed in its own config. If that
// config says so, it also reports the health of this machine and the cloud apps that
// were looked up. It never executes command lines it receives. What "remote" in that config
// lists can be done from afar, with an approval that the agent checks itself (see remote.go).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"sort"
	syncatomic "sync/atomic"
	"syscall"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/atomic"
	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/config"
	"github.com/mrnickrushing/siemless/agent/internal/fim"
	"github.com/mrnickrushing/siemless/agent/internal/inventory"
	"github.com/mrnickrushing/siemless/agent/internal/isolate"
	"github.com/mrnickrushing/siemless/agent/internal/state"
	"github.com/mrnickrushing/siemless/agent/internal/tail"
)

var version = "1.8.0" // set by -ldflags "-X main.version=..."

const maxBatchLines = 2000

type agent struct {
	cfg      config.Config
	st       *state.State
	api      *client.Client
	hostname string
	lastInv  time.Time
	lastFIM  time.Time
	shipped  int
	errors   syncatomic.Int64
	net      *network // nil unless the config lists networks
	isolated syncatomic.Bool
	remote   *remoteControl // nil unless the config allows it
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "remote" {
		os.Exit(remoteCLI(os.Args[2:]))
	}
	cfgPath := flag.String("config", defaultConfigPath(), "path to the agent JSON config")
	enroll := flag.String("enroll-token", os.Getenv("SIEMLESS_ENROLL_TOKEN"), "enroll-scoped token (first run)")
	server := flag.String("server", "", "SiemLess URL (overrides the config)")
	allowAtomic := flag.Bool("allow-atomic", false, "allow purple-team tests from the built-in catalog (lab hosts only)")
	once := flag.Bool("once", false, "run one cycle and exit (testing)")
	showVersion := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *showVersion {
		fmt.Println("siemless-agent", version)
		return
	}
	cfg, err := config.Load(*cfgPath)
	if *server != "" {
		cfg.Server = *server
		err = cfg.Validate()
	}
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	cfg.AllowAtomic = cfg.AllowAtomic || *allowAtomic

	st, err := state.Load(cfg.StateFile)
	if err != nil {
		log.Fatalf("state: %v", err)
	}
	api, err := client.New(cfg.Server, cfg.CAFile)
	if err != nil {
		log.Fatalf("client: %v", err)
	}
	host, _ := os.Hostname()
	a := &agent{cfg: cfg, st: st, api: api, hostname: host}
	a.isolated.Store(st.Isolated)
	a.net = newNetwork(a)

	if st.Token == "" {
		if *enroll == "" {
			log.Fatal("not enrolled: pass -enroll-token (an enroll-scoped token from Settings → API tokens)")
		}
		if err := a.enroll(*enroll); err != nil {
			log.Fatalf("enrolment failed: %v", err)
		}
	}
	api.Token = st.Token
	if a.remote, err = newRemote(a); err != nil {
		log.Fatalf("%v", err)
	}
	if st.Isolated {
		api.Pin(st.ServerIPs) // restarted while isolated: DNS is blocked
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("siemless-agent %s running for %s (atomic tests %s)", version, cfg.Server,
		map[bool]string{true: "ENABLED", false: "disabled"}[cfg.AllowAtomic])
	if a.net != nil && !*once {
		log.Printf("watching networks: %v", a.net.allow.Strings())
		go a.net.loop(ctx)
		if len(cfg.SNMP) > 0 {
			go newHealth(a.net).loop(ctx)
		}
		if cfg.Flows != nil {
			go newTraffic(a.net).loop(ctx)
		}
		if a.net.configs != nil {
			go a.net.configs.loop(ctx)
		}
	}
	if cfg.Computer != nil && !*once {
		go newComputer(a).loop(ctx)
	}
	if w := newApps(a); w != nil && !*once {
		go w.loop(ctx)
	}
	for {
		a.cycle(ctx)
		if *once {
			return
		}
		select {
		case <-ctx.Done():
			_ = st.Save()
			return
		case <-time.After(time.Duration(cfg.PollSec) * time.Second):
		}
	}
}

func defaultConfigPath() string {
	if runtime.GOOS == "windows" {
		return `C:\ProgramData\SiemLess\agent.json`
	}
	return "/etc/siemless/agent.json"
}

func (a *agent) capabilities() map[string]any {
	ids := make([]string, 0, len(atomic.Catalog))
	for id, t := range atomic.Catalog {
		if t.OS == runtime.GOOS {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return map[string]any{"logs": true, "fim": true, "inventory": true,
		"isolation": runtime.GOOS == "linux" || runtime.GOOS == "windows", "atomic": a.cfg.AllowAtomic, "atomic_tests": ids,
		"network": a.net != nil, "inspect": a.net != nil, "wifi": a.net != nil && a.cfg.WiFi, "roams": a.net != nil && a.net.home.Guarded(), "snmp": a.net != nil && len(a.cfg.SNMP) > 0,
		"flows": a.net != nil && a.cfg.Flows != nil, "configs": a.net != nil && a.net.configs != nil,
		"computer": a.cfg.Computer != nil, "apps": watchesApps(a.cfg), "remote": a.remote.offers()}
}

func localIPs() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
			out = append(out, ipn.IP.String())
		}
	}
	return out
}

func (a *agent) enroll(token string) error {
	resp, err := a.api.Enroll(token, client.EnrollRequest{
		Hostname: a.hostname, OS: runtime.GOOS, Arch: runtime.GOARCH, AgentVersion: version,
		IPAddresses: localIPs(), Capabilities: a.capabilities(), AtomicOptIn: a.cfg.AllowAtomic,
	})
	if err != nil {
		return err
	}
	a.st.EndpointID, a.st.Token = resp.EndpointID, resp.Token
	log.Printf("enrolled as endpoint %s", resp.EndpointID)
	return a.st.Save()
}

func (a *agent) cycle(ctx context.Context) {
	a.shipLogs()
	if time.Since(a.lastFIM) >= time.Duration(a.cfg.FIMIntervalSec)*time.Second {
		a.runFIM()
	}
	if time.Since(a.lastInv) >= 24*time.Hour {
		a.sendInventory(ctx)
	}
	a.isolated.Store(a.st.Isolated)
	if a.net != nil {
		a.net.isolated.Store(a.st.Isolated)
	}
	a.handleCommands(ctx)
	hb := client.Heartbeat{AgentVersion: version, IPAddresses: localIPs(), Isolated: a.st.Isolated,
		Capabilities: a.capabilities(),
		Stats: map[string]any{"lines_shipped": a.shipped, "errors": a.errors.Load(), "fim_files": len(a.st.FIM),
			"goos": runtime.GOOS, "goarch": runtime.GOARCH}}
	if err := a.api.Heartbeat(hb); err != nil {
		a.fail("heartbeat", err)
	}
	if err := a.st.Save(); err != nil {
		a.fail("state", err)
	}
}

func (a *agent) fail(what string, err error) {
	a.errors.Add(1)
	var he *client.HTTPError
	if errors.As(err, &he) && he.Status == 401 {
		log.Fatalf("%s: the server revoked this endpoint (401); re-enrol to continue", what)
	}
	log.Printf("%s: %v", what, err)
}

func (a *agent) shipLogs() {
	for _, path := range a.cfg.LogPaths {
		lines, next, err := tail.ReadNew(path, a.st.Offsets[path])
		if err != nil {
			a.fail("tail "+path, err)
			continue
		}
		for start := 0; start < len(lines); start += maxBatchLines {
			end := min(start+maxBatchLines, len(lines))
			if err := a.api.Ship(lines[start:end], a.cfg.LogSource); err != nil {
				a.fail("ship "+path, err)
				goto nextFile // keep the old offset: retried next cycle
			}
			a.shipped += end - start
		}
		a.st.Offsets[path] = next
	nextFile:
	}
}

func (a *agent) runFIM() {
	a.lastFIM = time.Now()
	cur := fim.Scan(a.cfg.FIMPaths)
	changes := fim.Diff(a.st.FIM, cur, a.hostname, time.Now())
	if len(changes) > 0 {
		if err := a.api.Ship(fim.Lines(changes), a.cfg.LogSource); err != nil {
			a.fail("fim", err)
			return // keep the old baseline so the changes are reported again
		}
	}
	a.st.FIM = cur
}

func (a *agent) sendInventory(ctx context.Context) {
	pkgs, err := inventory.Collect(ctx)
	if err != nil {
		a.fail("inventory", err)
		return
	}
	if err := a.api.Inventory(pkgs); err != nil {
		a.fail("inventory upload", err)
		return
	}
	a.lastInv = time.Now()
}

func (a *agent) handleCommands(ctx context.Context) {
	cmds, err := a.api.Commands()
	if err != nil {
		a.fail("commands", err)
		return
	}
	for _, c := range cmds {
		if c.Kind == "net_scan" || c.Kind == "net_tool" || c.Kind == "net_config" {
			a.net.start(ctx, a, c) // these take a while, and must not hold up containment
			continue
		}
		if c.Kind == "remote_action" || c.Kind == "remote_open" {
			a.remote.start(ctx, a, c) // neither must these
			continue
		}
		res := a.execute(ctx, c)
		if err := a.api.Report(c.ID, res); err != nil {
			a.fail("report", err)
		}
	}
}

func (a *agent) execute(ctx context.Context, c client.Command) client.Result {
	switch c.Kind {
	case "isolate", "unisolate":
		var ips []string
		var port string
		var err error
		if c.Kind == "isolate" {
			ips, port, err = isolate.ServerEndpoints(a.cfg.Server)
		} else {
			// Releasing must not depend on DNS, which isolation blocks.
			_, port, err = isolate.ServerPort(a.cfg.Server)
			ips = a.st.ServerIPs
		}
		if err != nil {
			return client.Result{OK: false, Output: err.Error()}
		}
		apply, revert, err := isolate.Plan(runtime.GOOS, ips, port)
		if err != nil {
			return client.Result{OK: false, Output: err.Error()}
		}
		steps := apply
		if c.Kind == "unisolate" {
			steps = revert
		}
		out, err := isolate.Run(ctx, steps, c.Kind == "isolate")
		if err != nil {
			return client.Result{OK: false, Output: out + err.Error()}
		}
		a.st.Isolated = c.Kind == "isolate"
		a.isolated.Store(a.st.Isolated)
		if a.net != nil {
			a.net.isolated.Store(a.st.Isolated)
		}
		if a.st.Isolated {
			a.st.ServerIPs = ips
			a.api.Pin(ips) // DNS is now blocked: keep reaching the server by address
		} else {
			a.st.ServerIPs = nil
			a.api.Pin(nil)
		}
		return client.Result{OK: true, Output: out, Details: map[string]any{"allowed": ips, "port": port}}
	case "inventory":
		a.lastInv = time.Time{}
		a.sendInventory(ctx)
		return client.Result{OK: true, Output: "inventory sent"}
	case "atomic":
		id, _ := c.Params["test_id"].(string)
		out, err := atomic.Execute(ctx, id, a.cfg.AllowAtomic)
		if err != nil {
			return client.Result{OK: false, Output: out + " " + err.Error(), Details: map[string]any{"test_id": id}}
		}
		return client.Result{OK: true, Output: out, Details: map[string]any{"test_id": id}}
	}
	return client.Result{OK: false, Output: fmt.Sprintf("unknown command %q", c.Kind)}
}
