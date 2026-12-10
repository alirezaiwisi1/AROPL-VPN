// Package tun has what the phone's VPN needs besides the proxy: the range
// of addresses that stand for names (hev-socks5-tunnel hands them out), the
// addresses that lead nowhere through the VPN, and the way into a SOCKS5
// proxy's UDP (SOCKS5Associate).
package tun

import (
	"net"
	"net/netip"
)

// fakeRange holds the addresses that stand for names: 198.18.0.0/15, set
// aside for benchmarking (RFC 2544), so no real site uses it.
var fakeRange = netip.MustParsePrefix("198.18.0.0/15")

// IsFake reports whether addr is in the range of addresses that stand for
// names.
func IsFake(addr netip.Addr) bool { return fakeRange.Contains(addr.Unmap()) }

// FakeNet is that range as a network and a netmask.
func FakeNet() (network, netmask string) {
	return fakeRange.Addr().String(), net.IP(net.CIDRMask(fakeRange.Bits(), 32)).String()
}

// vpnNet holds the phone's VPN interface's own addresses (CoreService.kt): its
// DNS server is one of them. Nothing else listens there.
var vpnNet = netip.MustParsePrefix("172.19.0.0/30")

// filterNets hold the addresses Iran's filtering DNS gives for blocked
// names. An app may have cached one from before the VPN started; through
// the VPN the name resolves properly (fake address, then Mozilla), so a
// connection to one is refused at once, and the app asks again.
var filterNets = []netip.Prefix{
	netip.MustParsePrefix("10.10.34.0/24"),
	netip.MustParsePrefix("2001:4188:2:600:10:10:34:0/120"),
}

// IsFilterAddress reports whether addr is a filtering DNS's answer.
func IsFilterAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, n := range filterNets {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

// IsVPNAddress reports whether addr is one of the VPN interface's own.
func IsVPNAddress(addr netip.Addr) bool { return vpnNet.Contains(addr.Unmap()) }
