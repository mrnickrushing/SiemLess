// Package computer reads the state of the machine the agent runs on: load, disks, the services named in the local config,
// its Wi-Fi and how fast it reaches the network. It changes nothing, and the server has no say in what is read.
package computer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	MaxServices  = 20
	maxDisks     = 16
	topProcesses = 5
)

// Config is the "computer" block of the local config. Without it nothing is read.
type Config struct {
	// AlwaysOn says this is a server: that it restarts or stops reporting is worth an alert.
	AlwaysOn bool `json:"always_on"`
	// Services that should be running.
	Services []string `json:"services,omitempty"`
	// Processes adds the names of the programs that use the most processor and memory.
	Processes bool `json:"processes"`
	// Wifi adds the name of the wireless network and how well it is received.
	Wifi bool `json:"wifi"`
	// SpeedURL is a file that is downloaded every six hours (at most 25 MB) to see how fast the connection is.
	SpeedURL string `json:"speed_url,omitempty"`
	// Apps looks for cloud apps from the built-in list among the names this computer looked up recently.
	Apps bool `json:"apps"`
}

var serviceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:$ -]{0,99}$`)

func (c Config) Validate() error {
	if len(c.Services) > MaxServices {
		return fmt.Errorf("computer: at most %d services", MaxServices)
	}
	seen := map[string]bool{}
	for _, s := range c.Services {
		if !serviceName.MatchString(s) {
			return fmt.Errorf("computer: %q is not the name of a service", s)
		}
		if seen[strings.ToLower(s)] {
			return fmt.Errorf("computer: the service %s is listed twice", s)
		}
		seen[strings.ToLower(s)] = true
	}
	if c.SpeedURL != "" {
		u, err := url.Parse(c.SpeedURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.New("computer: speed_url is a https address without a password")
		}
	}
	return nil
}

type Disk struct {
	Name  string `json:"name"`
	Used  uint64 `json:"used"`
	Total uint64 `json:"total"`
}

type Service struct {
	Name string `json:"name"`
	// State is running, stopped, changing, missing when there is no such service, or unknown when nobody would say.
	State string `json:"state"`
}

type Process struct {
	Name string  `json:"name"`
	CPU  float64 `json:"cpu"` // percent of the whole machine
	Mem  uint64  `json:"mem"`
}

type Wifi struct {
	Name   string  `json:"name"`
	Signal int     `json:"signal"` // percent
	Rate   float64 `json:"rate,omitempty"`
}

// Way is how fast the computer reaches its router and the internet.
type Way struct {
	GatewayMS  *float64 `json:"gateway_ms,omitempty"` // nothing if it does not answer pings
	InternetMS *float64 `json:"internet_ms,omitempty"`
}

type Report struct {
	AlwaysOn  bool      `json:"always_on"`
	OS        string    `json:"os"`
	Uptime    int64     `json:"uptime"`
	Cores     int       `json:"cores"`
	CPU       *float64  `json:"cpu,omitempty"`
	MemUsed   uint64    `json:"mem_used"`
	MemTotal  uint64    `json:"mem_total"`
	SwapUsed  uint64    `json:"swap_used"`
	SwapTotal uint64    `json:"swap_total"`
	Disks     []Disk    `json:"disks"`
	InBps     *float64  `json:"in_bps,omitempty"`
	OutBps    *float64  `json:"out_bps,omitempty"`
	Services  []Service `json:"services"`
	Processes []Process `json:"processes"`
	Wifi      *Wifi     `json:"wifi,omitempty"`
	Way       *Way      `json:"way,omitempty"`
	Mbps      *float64  `json:"mbps,omitempty"` // only when it was measured for this report
}

// counters only grow, so two readings are needed for anything per second.
type counters struct {
	at         time.Time
	busy, all  uint64 // processor time
	ifIndex    string
	in, out    uint64
	procs      map[int]uint64
	procsNames map[int]string
}

type Reader struct {
	cfg  Config
	last counters
}

func NewReader(cfg Config) *Reader { return &Reader{cfg: cfg} }

// Read is called every few minutes. What is missing on this machine stays empty.
func (r *Reader) Read(ctx context.Context) Report {
	out := Report{AlwaysOn: r.cfg.AlwaysOn, Disks: []Disk{}, Services: []Service{}, Processes: []Process{}}
	now, mem := r.measure(&out)
	out.Disks = bounded(out.Disks)
	out.CPU, out.InBps, out.OutBps = rates(r.last, now)
	if r.cfg.Processes {
		out.Processes = top(r.last, now, mem)
	}
	if len(r.cfg.Services) > 0 {
		out.Services = complete(services(ctx, r.cfg.Services), r.cfg.Services)
	}
	if r.cfg.Wifi {
		out.Wifi = wifi(ctx)
	}
	r.last = now
	return out
}

// bounded keeps to what the server takes: it would refuse the whole report otherwise.
func bounded(disks []Disk) []Disk {
	for i := range disks {
		disks[i].Name = printable(disks[i].Name, 200)
	}
	return disks[:min(len(disks), maxDisks)]
}

// complete puts in what could not be found out, so that it does not look as if the config no longer names it.
func complete(got []Service, names []string) []Service {
	state := map[string]string{}
	for _, s := range got {
		state[s.Name] = s.State
	}
	out := make([]Service, 0, len(names))
	for _, n := range names {
		if state[n] == "" {
			state[n] = "unknown"
		}
		out = append(out, Service{n, state[n]})
	}
	return out
}

func rates(a, b counters) (cpu, in, out *float64) {
	if b.all > a.all && a.all > 0 && b.busy >= a.busy {
		p := min(100, float64(b.busy-a.busy)/float64(b.all-a.all)*100)
		cpu = &p
	}
	secs := b.at.Sub(a.at).Seconds()
	// Another connection, or a counter that started over, says nothing about what happened in between.
	if a.ifIndex != "" && a.ifIndex == b.ifIndex && secs > 0 && b.in >= a.in && b.out >= a.out {
		x, y := float64(b.in-a.in)*8/secs, float64(b.out-a.out)*8/secs
		in, out = &x, &y
	}
	return
}

// top is the programs that used the most processor time since the last reading, and those that hold the most memory.
// Programs of the same name are taken together.
func top(a, b counters, mem map[int]uint64) []Process {
	by := map[string]*Process{}
	for pid, t := range b.procs {
		name := printable(b.procsNames[pid], 60)
		if name == "" {
			continue
		}
		if by[name] == nil {
			by[name] = &Process{Name: name}
		}
		by[name].Mem += mem[pid]
		// A number that was given to another program since is not a difference.
		if before, ok := a.procs[pid]; ok && a.procsNames[pid] == b.procsNames[pid] && t >= before && b.all > a.all {
			by[name].CPU += float64(t-before) / float64(b.all-a.all) * 100
		}
	}
	all := make([]Process, 0, len(by))
	for _, p := range by {
		p.CPU = min(100, float64(int(p.CPU*10+0.5))/10)
		all = append(all, *p)
	}
	picked, out := map[string]bool{}, []Process{}
	take := func(more func(x, y Process) bool, worth func(Process) bool) {
		sort.Slice(all, func(i, j int) bool {
			if more(all[i], all[j]) != more(all[j], all[i]) {
				return more(all[i], all[j])
			}
			return all[i].Name < all[j].Name
		})
		for _, p := range all[:min(len(all), topProcesses)] {
			if worth(p) && !picked[p.Name] {
				picked[p.Name] = true
				out = append(out, p)
			}
		}
	}
	take(func(x, y Process) bool { return x.CPU > y.CPU }, func(p Process) bool { return p.CPU > 0 })
	take(func(x, y Process) bool { return x.Mem > y.Mem }, func(p Process) bool { return p.Mem > 0 })
	return out
}

// Gateway is the router this computer sends everything else to, if it has one.
func Gateway() (netip.Addr, bool) {
	ip, _, ok := route()
	return ip, ok
}

func printable(s string, limit int) string {
	var b strings.Builder
	for _, c := range s {
		if c >= ' ' && c != 0x7f && c != 0xfffd && (c < 0x80 || c >= 0xa0) && b.Len() < limit {
			b.WriteRune(c)
		}
	}
	return strings.TrimSpace(b.String())
}

// percent turns a received power into the percentage Windows shows for it.
func percent(dbm float64) int { return int(max(0, min(100, 2*(dbm+100)))) }
