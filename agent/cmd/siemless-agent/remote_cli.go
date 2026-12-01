package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/mrnickrushing/siemless/agent/internal/client"
	"github.com/mrnickrushing/siemless/agent/internal/config"
	"github.com/mrnickrushing/siemless/agent/internal/remote"
)

const remoteUsage = `On a machine with the agent (as the user the agent runs as):
  siemless-agent remote agent-key [-config FILE]     the key to enter on your computer
  siemless-agent remote new-secret                   a secret for one phone and this one agent

On your own computer:
  siemless-agent remote my-key                       the key to enter in the agent's config
  siemless-agent remote add NAME AGENT-KEY SERVER    remember a machine
  siemless-agent remote list
  siemless-agent remote terminal NAME CODE           a terminal on it
  siemless-agent remote tunnel NAME CODE TARGET      make TARGET (address:port) reachable on this computer

CODE is made in SiemLess: open the machine, then Remote.
`

// book is what this computer knows about machines. Keys in it are compared with, never taken from, what the server says.
type book struct {
	Machines map[string]machine `json:"machines"`
}

type machine struct {
	Key    string `json:"key"`
	Server string `json:"server"`
	CAFile string `json:"ca_file,omitempty"`
}

var (
	machineRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	codeRe    = regexp.MustCompile(`^([0-9a-f]{8}-[0-9a-f-]{27})\.([A-Za-z0-9_-]{40,60})$`)
)

func bookDir() (string, error) {
	d, err := os.UserConfigDir()
	return filepath.Join(d, "siemless"), err
}

func readBook() (book, string, error) {
	b := book{Machines: map[string]machine{}}
	d, err := bookDir()
	if err != nil {
		return b, "", err
	}
	p := filepath.Join(d, "machines.json")
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return b, p, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &b)
	}
	if b.Machines == nil {
		b.Machines = map[string]machine{}
	}
	return b, p, err
}

func remoteCLI(args []string) int {
	code, err := remoteCommand(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return code
}

func remoteCommand(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Print(remoteUsage)
		return 2, nil
	}
	fs := flag.NewFlagSet("remote "+args[0], flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to the agent JSON config")
	ca := fs.String("ca-file", "", "a private CA of the server")
	listen := fs.String("listen", "127.0.0.1:0", "where a tunnel listens on this computer")
	if err := fs.Parse(args[1:]); err != nil {
		return 2, nil
	}
	a := fs.Args()
	want := map[string]int{"agent-key": 0, "new-secret": 0, "my-key": 0, "list": 0, "add": 3, "terminal": 2, "tunnel": 3}
	if n, ok := want[args[0]]; !ok || len(a) != n {
		fmt.Print(remoteUsage)
		return 2, nil
	}
	switch args[0] {
	case "new-secret":
		s, err := remote.NewSecret()
		if err != nil {
			return 1, err
		}
		fmt.Printf("%s\n\nEnter it in the agent's config, and in the app: the computer, then Remote, then Pair.\nUse a new one for every agent and every phone. Nobody else needs to see it.\n", s)
		return 0, nil
	case "agent-key":
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return 1, err
		}
		file, _ := remoteFiles(cfg.StateFile)
		k, err := remote.LoadKey(file)
		if err != nil {
			return 1, err
		}
		fmt.Println(remote.Public(k))
		return 0, nil
	case "my-key":
		k, err := myKey()
		if err != nil {
			return 1, err
		}
		fmt.Println(remote.Public(k))
		return 0, nil
	}
	b, path, err := readBook()
	if err != nil {
		return 1, err
	}
	switch args[0] {
	case "list":
		names := make([]string, 0, len(b.Machines))
		for n := range b.Machines {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Printf("%s  %s  %s\n", n, b.Machines[n].Key, b.Machines[n].Server)
		}
		return 0, nil
	case "add":
		return 0, addMachine(b, path, a[0], a[1], a[2], *ca)
	}
	m, ok := b.Machines[a[0]]
	if !ok {
		return 1, fmt.Errorf("%s is not known here: run siemless-agent remote add first", a[0])
	}
	h := remote.Hello{Kind: args[0]}
	if args[0] == "tunnel" {
		h.Target = a[2]
		host, _, err := net.SplitHostPort(*listen)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return 1, errors.New("a tunnel listens on this computer only, like 127.0.0.1:8443")
		}
	} else if h.Cols, h.Rows, err = windowSize(); err != nil {
		return 1, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s, err := open(ctx, m, a[1], h)
	if err != nil {
		return 1, err
	}
	defer s.Close()
	if args[0] == "tunnel" {
		return 0, tunnelTo(ctx, s, *listen, a[2])
	}
	return terminal(s)
}

func addMachine(b book, path, name, key, server, ca string) error {
	if !machineRe.MatchString(name) {
		return errors.New("a machine's name consists of letters, digits, dots, dashes and underscores")
	}
	if err := remote.CheckKey(key); err != nil {
		return err
	}
	c := config.Defaults()
	c.Server = server
	if err := c.Validate(); err != nil {
		return err
	}
	if old, ok := b.Machines[name]; ok && old.Key != key {
		return fmt.Errorf("%s is known with another key. If its agent was really installed anew, remove it from %s first", name, path)
	}
	b.Machines[name] = machine{Key: key, Server: strings.TrimRight(server, "/"), CAFile: ca}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	if err := remote.WriteFile(path, data); err != nil {
		return err
	}
	fmt.Println("remembered", name)
	return nil
}

func open(ctx context.Context, m machine, code string, h remote.Hello) (*remote.Session, error) {
	p := codeRe.FindStringSubmatch(code)
	if p == nil {
		return nil, errors.New("that is not a code from SiemLess")
	}
	k, err := myKey()
	if err != nil {
		return nil, err
	}
	api, err := client.New(m.Server, m.CAFile)
	if err != nil {
		return nil, err
	}
	fmt.Fprintln(os.Stderr, "Waiting for the agent. It asks for work every 15 seconds.")
	return remote.Start(ctx, remote.Relay(ctx, api.HTTP, api.Base+"/api/v1/remote/relay/"+p[1], p[2]), k, m.Key, h)
}

func tunnelTo(ctx context.Context, s *remote.Session, listen, target string) error {
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s is now reachable at %s, for programs on this computer. Ctrl-C ends it.\n", target, l.Addr())
	stop := context.AfterFunc(ctx, func() { l.Close(); s.Close() })
	defer stop()
	err = s.Tunnel(l)
	if ctx.Err() != nil || remote.Ended(err) {
		return nil
	}
	return err
}

func myKey() (ed25519.PrivateKey, error) {
	d, err := bookDir()
	if err != nil {
		return nil, err
	}
	return remote.LoadKey(filepath.Join(d, "remote.key"))
}
