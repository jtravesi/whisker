package scope

import (
	"net/netip"
	"strings"
)

// Class says whether scans may reach an address (SEC-02).
type Class int

// Classes, from the least to the most restricted.
const (
	// Public addresses need no approval.
	Public Class = iota
	// Private addresses need an admin's approval.
	Private
	// Never: not even an admin can approve them.
	Never
)

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

var (
	// Private and shared ranges that an admin can approve.
	private = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")

	// Cloud metadata services outside link-local, which come before the
	// ranges they are in: Alibaba, Azure, AWS, Google, Oracle, Scaleway.
	metadata = prefixes(
		"100.100.100.200/32", "fd00:100::100:200/128", "168.63.129.16/32", "fd00:ec2::/64",
		"fd20:ce::254/128", "fd00:c1::a9fe:a9fe/128", "fd00:42::42/128",
	)

	// IPv4 that is not on the internet and that nobody can approve (IANA's
	// special-purpose registry).
	reserved4 = prefixes(
		"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	)

	// The IPv6 internet, and what is reserved in it.
	global6   = netip.MustParsePrefix("2000::/3")
	reserved6 = prefixes("2001::/23", "2001:db8::/32", "3fff::/20")

	// IPv6 that carries an IPv4 address, and the byte it starts at.
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
	sixTo4 = netip.MustParsePrefix("2002::/16")
)

// ThisComputerAddress stands for the computer where whisker runs, whatever
// address it has. No other host can have it: loopback is Never.
var ThisComputerAddress = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// ThisComputer says whether a host, as ParseHost returns it, means the
// computer where whisker runs. In a container it would be the container
// itself, so whoever connects must go to the computer instead. Other names
// that lead to a loopback address are not this computer, and stay Never.
func ThisComputer(name string) bool {
	return name == "localhost" || strings.HasSuffix(name, ".localhost") || name == "127.0.0.1" || name == "::1"
}

func in(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// embedded4 returns the IPv4 address that a carries, if it does.
func embedded4(a netip.Addr) (netip.Addr, bool) {
	b := a.As16()
	switch {
	case a.Is4In6():
		return a.Unmap(), true
	case nat64.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), true
	case sixTo4.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}
	return netip.Addr{}, false
}

// Classify says whether scans may reach the address. own are the networks
// whisker's services are connected to: always Never. An IPv6 address that
// carries an IPv4 one is as restricted as the one it carries.
func Classify(a netip.Addr, own []netip.Prefix) Class {
	if !a.IsValid() || a.Zone() != "" {
		return Never
	}
	if a.Is6() {
		if a4, ok := embedded4(a); ok {
			if in(a, own) {
				return Never
			}
			return Classify(a4, own)
		}
	}
	switch {
	case in(a, own), in(a, metadata):
		return Never
	case in(a, private):
		return Private
	case a.Is4() && !in(a, reserved4), a.Is6() && global6.Contains(a) && !in(a, reserved6):
		return Public
	}
	return Never
}
