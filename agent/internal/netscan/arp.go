package netscan

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
)

const arpLen = 28

// arpRequest asks who has router.
func arpRequest(mac net.HardwareAddr, local, router netip.Addr) []byte {
	b := make([]byte, arpLen)
	binary.BigEndian.PutUint16(b[0:], 1)      // Ethernet
	binary.BigEndian.PutUint16(b[2:], 0x0800) // IPv4
	b[4], b[5] = 6, 4
	binary.BigEndian.PutUint16(b[6:], 1)
	copy(b[8:14], mac)
	l, r := local.As4(), router.As4()
	copy(b[14:18], l[:])
	copy(b[24:28], r[:])
	return b
}

// arpAnswer is the hardware address in an answer of router to this machine, sent by the device it names. What others
// were told and what was announced to everybody says nothing about now.
func arpAnswer(b, sender []byte, mac net.HardwareAddr, local, router netip.Addr) string {
	if len(b) < arpLen || len(sender) < 6 || binary.BigEndian.Uint16(b[0:]) != 1 || binary.BigEndian.Uint16(b[2:]) != 0x0800 ||
		b[4] != 6 || b[5] != 4 || binary.BigEndian.Uint16(b[6:]) != 2 {
		return ""
	}
	l, r := local.As4(), router.As4()
	if !bytes.Equal(b[14:18], r[:]) || !bytes.Equal(b[18:24], mac) || !bytes.Equal(b[24:28], l[:]) ||
		!bytes.Equal(b[8:14], sender[:6]) {
		return ""
	}
	return cleanMAC(net.HardwareAddr(b[8:14]).String())
}
