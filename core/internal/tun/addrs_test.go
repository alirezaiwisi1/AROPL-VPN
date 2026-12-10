package tun

import (
	"net/netip"
	"testing"
)

func TestVPNAddresses(t *testing.T) {
	if !IsVPNAddress(netip.MustParseAddr("172.19.0.2")) || IsVPNAddress(netip.MustParseAddr("172.19.0.9")) {
		t.Fatal("the VPN's own range is 172.19.0.0/30")
	}
}

func TestFilterAddresses(t *testing.T) {
	for _, a := range []string{"10.10.34.36", "10.10.34.34", "2001:4188:2:600:10:10:34:36", "::ffff:10.10.34.35"} {
		if !IsFilterAddress(netip.MustParseAddr(a)) {
			t.Errorf("%s is a filtering answer", a)
		}
	}
	for _, a := range []string{"10.10.35.1", "8.8.8.8", "2001:4188:2:600::1"} {
		if IsFilterAddress(netip.MustParseAddr(a)) {
			t.Errorf("%s is not", a)
		}
	}
}

func TestFakeNetIsTheRange(t *testing.T) {
	network, netmask := FakeNet()
	if network != "198.18.0.0" || netmask != "255.254.0.0" {
		t.Fatalf("%s %s", network, netmask)
	}
	if !IsFake(netip.MustParseAddr("198.19.255.254")) || IsFake(netip.MustParseAddr("198.20.0.1")) {
		t.Fatal("IsFake is not 198.18.0.0/15")
	}
}
