// Package netscan looks at the networks listed in the agent's own configuration: which devices are there, which TCP
// ports they answer on, and whether watched devices are up. It connects, pings and looks names up, nothing more.
//
// Every address is checked against that local list here, right before it is contacted. The server can only ask about
// networks whoever runs this host already allowed, whatever it sends.
package netscan

import (
	"fmt"
	"net/netip"
)

// MinPrefix bounds one network to 4096 addresses.
const MinPrefix = 20

var private = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16")}

// Allow is the list of networks this agent may look at.
type Allow []netip.Prefix

// ParseAllow accepts private IPv4 networks only.
func ParseAllow(cidrs []string) (Allow, error) {
	var out Allow
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("networks: %q is not a network like 192.168.1.0/24", c)
		}
		p = p.Masked()
		ok := false
		for _, r := range private {
			ok = ok || (p.Addr().Is4() && r.Contains(p.Addr()) && p.Bits() >= r.Bits())
		}
		if !ok {
			return nil, fmt.Errorf("networks: %s is not a private IPv4 network", c)
		}
		if p.Bits() < MinPrefix {
			return nil, fmt.Errorf("networks: %s is too large, the largest is a /%d", c, MinPrefix)
		}
		out = append(out, p)
	}
	return out, nil
}

// Contains says whether the agent may contact this address.
func (a Allow) Contains(ip netip.Addr) bool {
	for _, p := range a {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Network parses a network that lies entirely inside an allowed one.
func (a Allow) Network(cidr string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return p, fmt.Errorf("%q is not a network", cidr)
	}
	p = p.Masked()
	for _, q := range a {
		if p.Bits() >= q.Bits() && q.Contains(p.Addr()) {
			return p, nil
		}
	}
	return p, fmt.Errorf("%s is not in this agent's list of networks", p)
}

// Address parses an address inside an allowed network.
func (a Allow) Address(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return ip, fmt.Errorf("%q is not an address", s)
	}
	ip = ip.Unmap()
	if !a.Contains(ip) {
		return ip, fmt.Errorf("%s is not in this agent's list of networks", ip)
	}
	return ip, nil
}

// Strings lists the networks for reporting.
func (a Allow) Strings() []string {
	out := make([]string, 0, len(a))
	for _, p := range a {
		out = append(out, p.String())
	}
	return out
}

// Hosts are the usable addresses of a network: without its own and the broadcast address, if it has those.
func Hosts(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for ip := p.Addr(); ip.IsValid() && p.Contains(ip); ip = ip.Next() {
		out = append(out, ip)
	}
	if p.Bits() < 31 && len(out) > 2 {
		out = out[1 : len(out)-1]
	}
	return out
}
