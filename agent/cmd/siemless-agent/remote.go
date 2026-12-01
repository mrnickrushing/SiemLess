package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/netscan"
	"github.com/mrnickrushing/siemless/agent/internal/remote"
)

const sessionsAtOnce = 2

var idRe = regexp.MustCompile(`^[0-9a-f-]{36}$`)

// remoteControl carries out what somebody approved. It decides itself: see internal/remote.
type remoteControl struct {
	a        *agent
	cfg      remote.Config
	allow    netscan.Allow
	home     *netscan.Home
	gate     *remote.Gate
	key      ed25519.PrivateKey
	one      sync.Mutex // one action at a time
	sessions chan struct{}
	run      func(context.Context, [][]string) (string, error)
}

func remoteFiles(stateFile string) (key, used string) {
	dir := filepath.Dir(stateFile)
	return filepath.Join(dir, "remote.key"), filepath.Join(dir, "remote-used.json")
}

func newRemote(a *agent) (*remoteControl, error) {
	if a.cfg.Remote == nil {
		return nil, nil
	}
	allow, home, err := netscan.ParseNetworks(a.cfg.Networks)
	if err != nil {
		return nil, err
	}
	if a.net != nil {
		home = a.net.home // what one of them finds out about the router counts for both
	}
	keyFile, used := remoteFiles(a.cfg.StateFile)
	r := &remoteControl{a: a, cfg: *a.cfg.Remote, allow: allow, home: home, sessions: make(chan struct{}, sessionsAtOnce), run: remote.Do}
	if r.gate, err = remote.OpenGate(r.cfg, a.st.EndpointID, used); err != nil {
		return nil, err
	}
	if r.key, err = remote.LoadKey(keyFile); err != nil {
		return nil, err
	}
	log.Printf("remote control is allowed: %d services, %d commands, %d tunnels, terminal %v, reboot %v", len(r.cfg.Services),
		len(r.cfg.Commands), len(r.cfg.Tunnels), r.cfg.Terminal != nil, r.cfg.Reboot)
	return r, nil
}

// offers tells the server what can be asked for: names only, no command lines, no secrets and no keys. It is for
// showing. What counts is the config here.
func (r *remoteControl) offers() any {
	if r == nil {
		return false
	}
	commands := make([]string, 0, len(r.cfg.Commands))
	for n := range r.cfg.Commands {
		commands = append(commands, n)
	}
	sort.Strings(commands)
	phones, computers := []string{}, []string{}
	for _, p := range r.cfg.Approvers {
		if p.Secret != "" {
			phones = append(phones, p.Name)
		} else {
			computers = append(computers, p.Name)
		}
	}
	return map[string]any{"services": append([]string{}, r.cfg.Services...), "commands": commands, "reboot": r.cfg.Reboot,
		"terminal": r.cfg.Terminal != nil && remote.HasTerminal, "tunnels": append([]string{}, r.cfg.Tunnels...),
		"phones": phones, "computers": computers}
}

func (r *remoteControl) start(ctx context.Context, a *agent, c client.Command) {
	report := func(res client.Result) {
		if err := a.api.Report(c.ID, res); err != nil {
			a.fail("report", err)
		}
	}
	if r == nil {
		log.Printf("refused %s: the config allows no remote control", c.Kind)
		report(client.Result{Output: "refused: this agent's config allows no remote control", Details: map[string]any{"refused": true}})
		return
	}
	if c.Kind == "remote_open" {
		id, _ := c.Params["session_id"].(string)
		if !idRe.MatchString(id) {
			report(client.Result{Output: "not a session"})
			return
		}
		select {
		case r.sessions <- struct{}{}:
		default:
			report(client.Result{Output: "this agent has two sessions already"})
			return
		}
		go func() {
			defer func() { <-r.sessions }()
			report(r.session(ctx, id))
		}()
		return
	}
	at, _ := c.Params["at"].(float64)
	ap := remote.Approval{Approver: str(c, "approver"), Action: str(c, "action"), Target: str(c, "target"), At: int64(at), Proof: str(c, "proof")}
	// Nothing waits in line here: an approval is for now, and one that waited for a long command could be carried out
	// long after it ran out. One that comes at the wrong time is not used up.
	if !r.one.TryLock() {
		report(client.Result{Output: "busy with another action: nothing was done. Approve it again later."})
		return
	}
	if err := r.gate.Check(ap); err != nil {
		r.one.Unlock()
		log.Printf("refused remote %q %q: %v", ap.Action, ap.Target, err)
		report(client.Result{Output: "refused: " + err.Error(), Details: map[string]any{"refused": true}})
		return
	}
	go func() {
		defer r.one.Unlock()
		log.Printf("%s approved: %s %s", ap.Approver, ap.Action, ap.Target)
		steps, err := r.cfg.Steps(ap)
		out := ""
		if err == nil {
			out, err = r.run(ctx, steps)
		}
		res := client.Result{OK: err == nil, Output: out}
		if err != nil {
			log.Printf("%s %s: %v", ap.Action, ap.Target, err)
			res.Output += "\n" + err.Error()
		}
		report(res)
	}()
}

func (r *remoteControl) session(ctx context.Context, id string) client.Result {
	conn := remote.Relay(ctx, r.a.api.HTTP, r.a.api.Base+"/api/v1/endpoints/self/relay/"+id, r.a.api.Token)
	o := remote.Serve(ctx, conn, r.key, r.cfg, r.allow, r.home, func(o remote.Outcome) {
		log.Printf("remote %s to %s opened by %s", o.Kind, o.Target, o.Approver)
	})
	took := time.Since(o.Began).Round(time.Second)
	log.Printf("remote session ended after %s: %s %s by %q: %v", took, o.Kind, o.Target, o.Approver, o.Err)
	res := client.Result{OK: o.Err == nil, Output: "ended", Details: map[string]any{"approver": o.Approver, "kind": o.Kind,
		"target": o.Target, "seconds": int(took.Seconds())}}
	if o.Err != nil {
		res.Output = fmt.Sprintf("%.300s", o.Err)
		if errors.Is(o.Err, remote.ErrKey) || errors.Is(o.Err, remote.ErrNotAllowed) {
			res.Details["refused"] = true
		}
	}
	return res
}

func str(c client.Command, k string) string {
	s, _ := c.Params[k].(string)
	return s
}
