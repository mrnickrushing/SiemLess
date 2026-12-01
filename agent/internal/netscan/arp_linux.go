package netscan

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// CanCheckRouter says whether networks can have a router here.
const CanCheckRouter = true

const (
	arpTries = 3
	arpWait  = 400 * time.Millisecond
)

const iflaCarrierChanges = 35 // linux/if_link.h

// changes asks the kernel how often an interface lost or got its connection. /sys would not do: it can show the network
// of another namespace than the one this process is in.
func changes(index int) string {
	b, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		return ""
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return ""
	}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg ||
			int(int32(binary.NativeEndian.Uint32(m.Data[4:]))) != index {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return ""
		}
		for _, a := range attrs {
			if a.Attr.Type == iflaCarrierChanges && len(a.Value) == 4 {
				return strconv.FormatUint(uint64(binary.NativeEndian.Uint32(a.Value)), 10)
			}
		}
	}
	return ""
}

// askRouter asks on the network itself: the system's own table may remember the network this machine was on before.
func askRouter(s site, router netip.Addr) (string, error) {
	arp := uint16(syscall.ETH_P_ARP)
	proto := arp<<8 | arp>>8 // in network order
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return "", errors.New("asking for it needs root rights")
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: proto, Ifindex: s.ifi.Index}); err != nil {
		return "", err
	}
	to := &syscall.SockaddrLinklayer{Protocol: proto, Ifindex: s.ifi.Index, Halen: 6, Addr: [8]byte{255, 255, 255, 255, 255, 255}}
	req, buf := arpRequest(s.ifi.HardwareAddr, s.local, router), make([]byte, 256)
	for range arpTries {
		if err := syscall.Sendto(fd, req, 0, to); err != nil {
			return "", err
		}
		for end := time.Now().Add(arpWait); ; {
			left := time.Until(end)
			if left <= 0 {
				break
			}
			tv := syscall.NsecToTimeval(max(left, time.Millisecond).Nanoseconds())
			if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
				return "", err
			}
			n, from, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				if err == syscall.EAGAIN || err == syscall.EINTR {
					continue
				}
				return "", err
			}
			ll, ok := from.(*syscall.SockaddrLinklayer)
			if !ok || ll.Ifindex != s.ifi.Index {
				continue
			}
			if mac := arpAnswer(buf[:n], ll.Addr[:], s.ifi.HardwareAddr, s.local, router); mac != "" {
				return mac, nil
			}
		}
	}
	return "", errors.New("it does not answer")
}
