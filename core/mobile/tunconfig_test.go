package mobile

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/tun"
)

func TestTun2SocksConfig(t *testing.T) {
	config, err := tun2socksConfig(1500, "127.0.0.1:40123", "tun", "se-cr_et", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"mtu: 1500",
		"address: '127.0.0.1'",
		"port: 40123",
		"username: 'tun'",
		"password: 'se-cr_et'",
		"pipeline: true",
		// The first part of tun.IsFake's range, and the VPN's DNS server in CoreService.kt.
		"network: 198.18.0.0",
		"netmask: 255.255.192.0",
		"address: 172.19.0.2",
		"tcp-read-write-timeout: 86400000",
		"max-session-count: 3000",
	} {
		if !strings.Contains(config, want) {
			t.Errorf("no %q in:\n%s", want, config)
		}
	}
	if _, err := tun2socksConfig(1500, "no port", "tun", "x", 0); err == nil {
		t.Error("a bad listener address gave a configuration")
	}
}

// Each tunnel takes the next /18 of the fake range, all eight inside it, and
// the library's cache fits in one (hev refuses cache-size > ~netmask).
func TestFakeSliceRotates(t *testing.T) {
	seen := map[string]bool{}
	for n := uint32(0); n < 8; n++ {
		network, netmask := fakeSlice(n)
		if netmask != "255.255.192.0" {
			t.Fatal(netmask)
		}
		a := netip.MustParseAddr(network)
		last := netip.AddrFrom4([4]byte{a.As4()[0], a.As4()[1], a.As4()[2] | 0x3f, 255})
		if !tun.IsFake(a) || !tun.IsFake(last) || seen[network] {
			t.Errorf("slice %d: %s", n, network)
		}
		seen[network] = true
	}
	if a, b := fakeSlice(8); a != "198.18.0.0" || b == "" {
		t.Errorf("slice 8 is %s, not the first again", a)
	}
	if n, _ := fakeSlice(7); n != "198.19.192.0" {
		t.Errorf("slice 7 is %s", n)
	}
	if !strings.Contains(mustConfig(t, 1), "network: 198.18.64.0") {
		t.Error("the second tunnel did not move on")
	}
	if tunCacheSize > 1<<14-1 {
		t.Errorf("cache-size %d does not fit a /18", tunCacheSize)
	}
}

func mustConfig(t *testing.T, n uint32) string {
	c, err := tun2socksConfig(1280, "127.0.0.1:1", "u", "p", n)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The count goes on across process starts, so the first tunnel after an app
// restart does not take the last process's first slice again.
func TestTunStartsOutliveTheProcess(t *testing.T) {
	file := filepath.Join(t.TempDir(), "tun-slice")
	saveTunStarts(file, 5)
	if n := loadTunStarts(file); n != 5 {
		t.Fatalf("loaded %d, want 5", n)
	}
	// Without a saved count, ten starts must not all begin at slice 0.
	zero := 0
	for range 10 {
		if loadTunStarts(filepath.Join(t.TempDir(), "none"))%8 == 0 {
			zero++
		}
	}
	if zero == 10 {
		t.Fatal("every start without a saved count began at slice 0")
	}
}
