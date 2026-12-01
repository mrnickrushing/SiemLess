package computer

import (
	"context"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	iphlpapi = syscall.NewLazyDLL("iphlpapi.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")
	ntdll    = syscall.NewLazyDLL("ntdll.dll")

	getSystemTimes       = kernel32.NewProc("GetSystemTimes")
	globalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	getTickCount64       = kernel32.NewProc("GetTickCount64")
	getLogicalDrives     = kernel32.NewProc("GetLogicalDrives")
	getDriveType         = kernel32.NewProc("GetDriveTypeW")
	getDiskFreeSpaceEx   = kernel32.NewProc("GetDiskFreeSpaceExW")
	processMemoryInfo    = kernel32.NewProc("K32GetProcessMemoryInfo")
	getBestRoute         = iphlpapi.NewProc("GetBestRoute")
	getIfEntry2          = iphlpapi.NewProc("GetIfEntry2")
	openSCManager        = advapi32.NewProc("OpenSCManagerW")
	openService          = advapi32.NewProc("OpenServiceW")
	queryServiceStatus   = advapi32.NewProc("QueryServiceStatus")
	closeServiceHandle   = advapi32.NewProc("CloseServiceHandle")
	rtlGetVersion        = ntdll.NewProc("RtlGetVersion")
)

// have says whether a function exists, since calling one that does not would end the agent.
func have(p *syscall.LazyProc) bool { return p.Find() == nil }

func ticks(f syscall.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }

func (r *Reader) measure(out *Report) (counters, map[int]uint64) {
	c := counters{at: time.Now(), procs: map[int]uint64{}, procsNames: map[int]string{}}
	out.Cores, out.OS = runtime.NumCPU(), version()
	if have(getTickCount64) {
		ms, _, _ := getTickCount64.Call()
		out.Uptime = int64(ms) / 1000
	}
	var idle, kernel, user syscall.Filetime
	if have(getSystemTimes) {
		if ok, _, _ := getSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); ok != 0 {
			c.all = ticks(kernel) + ticks(user) // the kernel's time includes idling
			c.busy = c.all - min(ticks(idle), c.all)
		}
	}
	m := struct {
		length, load                                                       uint32
		total, free, totalPage, freePage, totalVirtual, freeVirtual, extra uint64
	}{}
	m.length = uint32(unsafe.Sizeof(m))
	if have(globalMemoryStatusEx) {
		if ok, _, _ := globalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m))); ok != 0 {
			out.MemTotal, out.MemUsed = m.total, m.total-min(m.free, m.total)
			// The page file limit counts the memory too.
			out.SwapTotal = m.totalPage - min(m.total, m.totalPage)
			used := m.totalPage - min(m.freePage, m.totalPage)
			out.SwapUsed = min(used-min(out.MemUsed, used), out.SwapTotal)
		}
	}
	out.Disks = append(out.Disks, disks()...)
	if _, dev, _ := route(); dev != "" {
		if in, sent, ok := octets(dev); ok {
			c.ifIndex, c.in, c.out = dev, in, sent
		}
	}
	mem := map[int]uint64{}
	if r.cfg.Processes {
		processes(&c, mem)
	}
	return c, mem
}

func version() string {
	v := struct {
		size, major, minor, build, platform uint32
		service                             [128]uint16
		spMajor, spMinor, suite             uint16
		product, reserved                   byte
	}{}
	v.size = uint32(unsafe.Sizeof(v))
	if !have(rtlGetVersion) {
		return "Windows"
	}
	if status, _, _ := rtlGetVersion.Call(uintptr(unsafe.Pointer(&v))); status != 0 {
		return "Windows"
	}
	return windowsName(v.major, v.minor, v.build, v.product != 1)
}

func disks() []Disk {
	var out []Disk
	if !have(getLogicalDrives) || !have(getDriveType) || !have(getDiskFreeSpaceEx) {
		return out
	}
	mask, _, _ := getLogicalDrives.Call()
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		name := string(rune('A'+i)) + `:\`
		p, err := syscall.UTF16PtrFromString(name)
		if err != nil {
			continue
		}
		if kind, _, _ := getDriveType.Call(uintptr(unsafe.Pointer(p))); kind != 3 { // fixed
			continue
		}
		var mine, total, free uint64
		if ok, _, _ := getDiskFreeSpaceEx.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&mine)), uintptr(unsafe.Pointer(&total)),
			uintptr(unsafe.Pointer(&free))); ok != 0 && total > 0 {
			out = append(out, Disk{name[:2], total - min(free, total), total})
		}
	}
	return out
}

// route asks which way a packet to the internet would take. Nothing is sent.
func route() (netip.Addr, string, bool) {
	if !have(getBestRoute) {
		return netip.Addr{}, "", false
	}
	var row [14]uint32 // MIB_IPFORWARDROW
	if status, _, _ := getBestRoute.Call(uintptr(0x01010101), 0, uintptr(unsafe.Pointer(&row))); status != 0 {
		return netip.Addr{}, "", false
	}
	ip := addr4(row[3])
	return ip, strconv.FormatUint(uint64(row[4]), 10), !ip.IsUnspecified()
}

// octets reads the counters of an interface from a MIB_IF_ROW2, which is 1352 bytes long.
func octets(index string) (in, out uint64, ok bool) {
	n, err := strconv.ParseUint(index, 10, 32)
	if err != nil || !have(getIfEntry2) {
		return
	}
	var row [1352 / 8]uint64 // aligned for what is in there
	p := unsafe.Pointer(&row[0])
	*(*uint32)(unsafe.Add(p, 8)) = uint32(n)
	if status, _, _ := getIfEntry2.Call(uintptr(p)); status != 0 {
		return
	}
	return row[1208/8], row[1280/8], true
}

func processes(c *counters, mem map[int]uint64) {
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer syscall.CloseHandle(snap)
	var e syscall.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = syscall.Process32First(snap, &e); err == nil; err = syscall.Process32Next(snap, &e) {
		pid, name := int(e.ProcessID), syscall.UTF16ToString(e.ExeFile[:])
		if pid == 0 {
			continue // idling
		}
		h, err := syscall.OpenProcess(0x1000, false, e.ProcessID) // only its times and sizes
		if err != nil {
			continue
		}
		var created, exited, kernel, user syscall.Filetime
		if syscall.GetProcessTimes(h, &created, &exited, &kernel, &user) == nil {
			c.procs[pid], c.procsNames[pid] = ticks(kernel)+ticks(user), name
		}
		m := struct {
			size, faults uint32
			peak, ws     uintptr
			rest         [6]uintptr
		}{}
		m.size = uint32(unsafe.Sizeof(m))
		if have(processMemoryInfo) {
			if ok, _, _ := processMemoryInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&m)), uintptr(m.size)); ok != 0 {
				mem[pid] = uint64(m.ws)
			}
		}
		_ = syscall.CloseHandle(h)
	}
}

func services(_ context.Context, names []string) []Service {
	out := []Service{}
	if !have(openSCManager) || !have(openService) || !have(queryServiceStatus) || !have(closeServiceHandle) {
		return out
	}
	m, _, _ := openSCManager.Call(0, 0, 1) // connect
	if m == 0 {
		return out
	}
	defer closeServiceHandle.Call(m)
	for _, n := range names {
		p, err := syscall.UTF16PtrFromString(n)
		if err != nil {
			continue
		}
		h, _, why := openService.Call(m, uintptr(unsafe.Pointer(p)), 4) // query its status
		if h == 0 {
			if why == syscall.Errno(1060) {
				out = append(out, Service{n, "missing"})
			}
			continue
		}
		var st [7]uint32
		if ok, _, _ := queryServiceStatus.Call(h, uintptr(unsafe.Pointer(&st))); ok != 0 {
			s := "changing"
			switch st[1] {
			case 4:
				s = "running"
			case 1, 7:
				s = "stopped"
			}
			out = append(out, Service{n, s})
		}
		closeServiceHandle.Call(h)
	}
	return out
}

func wifi(ctx context.Context) *Wifi {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "netsh", "wlan", "show", "interfaces").Output() // fixed arguments
	if err != nil {
		return nil
	}
	return parseNetsh(string(b))
}
