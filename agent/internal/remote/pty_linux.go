package remote

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// HasTerminal says whether this system can open terminals.
const HasTerminal = true

type term struct {
	master *os.File
	cmd    *exec.Cmd
	exited chan struct{} // the shell is gone; something in the background may still hold the terminal open
}

func ioctl(f *os.File, req uintptr, arg unsafe.Pointer) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var errno syscall.Errno
	if err := c.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, req, uintptr(arg))
	}); err != nil {
		return err
	}
	if errno != 0 {
		return errno
	}
	return nil
}

func openTerminal(name string, cols, rows uint16) (*term, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return nil, fmt.Errorf("the user %s does not exist on this machine", name)
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return nil, errors.New("the user has no numeric id")
	}
	shell := loginShell(name)
	if base := filepath.Base(shell); base == "nologin" || base == "false" {
		return nil, fmt.Errorf("the user %s may not log in on this machine", name)
	}
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var unlock, n int32
	if err = ioctl(master, syscall.TIOCSPTLCK, unsafe.Pointer(&unlock)); err == nil {
		err = ioctl(master, syscall.TIOCGPTN, unsafe.Pointer(&n))
	}
	if err != nil {
		master.Close()
		return nil, err
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		return nil, err
	}
	defer slave.Close()
	t := &term{master: master, cmd: exec.Command(shell)}
	_ = t.resize(cols, rows)
	t.cmd.Args = []string{"-" + filepath.Base(shell)} // a login shell
	t.cmd.Stdin, t.cmd.Stdout, t.cmd.Stderr = slave, slave, slave
	t.cmd.Env = []string{"TERM=xterm-256color", "LANG=C.UTF-8", "HOME=" + u.HomeDir, "USER=" + name, "LOGNAME=" + name,
		"SHELL=" + shell, "PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"}
	t.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if int(uid) != os.Getuid() || int(gid) != os.Getgid() {
		var groups []uint32
		ids, err := u.GroupIds()
		if err != nil {
			master.Close()
			return nil, err
		}
		for _, g := range ids {
			if v, err := strconv.ParseUint(g, 10, 32); err == nil {
				groups = append(groups, uint32(v))
			}
		}
		// Without the groups of the agent: it usually runs as root.
		t.cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}
		_ = slave.Chown(int(uid), int(gid))
	}
	if t.cmd.Dir = u.HomeDir; !isDir(u.HomeDir) {
		t.cmd.Dir = "/"
	}
	if err := t.cmd.Start(); err != nil {
		master.Close()
		return nil, err
	}
	t.exited = make(chan struct{})
	go func() { _ = t.cmd.Wait(); close(t.exited) }()
	return t, nil
}

func isDir(p string) bool {
	i, err := os.Stat(p)
	return err == nil && i.IsDir()
}

func loginShell(name string) string {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return "/bin/sh"
	}
	defer f.Close()
	for s := bufio.NewScanner(f); s.Scan(); {
		if p := strings.Split(s.Text(), ":"); len(p) == 7 && p[0] == name && filepath.IsAbs(p[6]) {
			return p[6]
		}
	}
	return "/bin/sh"
}

func (t *term) resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 {
		cols, rows = 80, 24
	}
	ws := struct{ rows, cols, x, y uint16 }{rows, cols, 0, 0}
	return ioctl(t.master, syscall.TIOCSWINSZ, unsafe.Pointer(&ws))
}

// close ends everything that was started in the terminal, also what moved to the background. What detached itself
// on purpose (setsid, a service) stays, as it does after any login.
func (t *term) close() int {
	sid := t.cmd.Process.Pid
	for _, p := range inSession(sid) {
		_ = syscall.Kill(p, syscall.SIGHUP)
	}
	t.master.Close()
	for i := 0; i < 20 && len(inSession(sid)) > 0; i++ { // a moment to save their work
		time.Sleep(100 * time.Millisecond)
	}
	for _, p := range inSession(sid) {
		_ = syscall.Kill(p, syscall.SIGKILL)
	}
	<-t.exited
	return t.cmd.ProcessState.ExitCode()
}

func inSession(sid int) []int {
	var out []int
	dirs, _ := filepath.Glob("/proc/[0-9]*/stat")
	for _, p := range dirs {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		// The name in brackets can contain anything, so count from its end: state, parent, group, session.
		s := string(b)
		f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
		if len(f) > 3 && f[3] == strconv.Itoa(sid) {
			if pid, err := strconv.Atoi(filepath.Base(filepath.Dir(p))); err == nil {
				out = append(out, pid)
			}
		}
	}
	return out
}
