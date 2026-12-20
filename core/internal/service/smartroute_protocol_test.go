package service

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/smartroute"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// A winner that is not WireGuard, and a probe that fails, give the user's
// WARP protocol back: the probe's --wg is not a setting.
func TestSmartRouteKeepsTheUsersWarpProtocol(t *testing.T) {
	d := newTestDaemon(t)
	t.Cleanup(func() { warp.SetProtocol(warp.ProtocolMasque) })
	mozilla, ok := smartroute.ByID("mozilla-h2")
	if !ok {
		t.Fatal("no mozilla-h2 candidate")
	}
	warp.SetProtocol(warp.ProtocolWG)
	if passed, _ := d.smartRouteWarpProbe(mozilla); !passed {
		t.Fatal("a non-WG candidate needs no probe")
	}
	if got := warp.Protocol(); got != warp.ProtocolMasque {
		t.Fatalf("protocol after a non-WG winner = %q, want the user's masque", got)
	}
	// A probe that fails gives it back too.
	engine := filepath.Join(t.TempDir(), "aether")
	if err := os.WriteFile(engine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		warp.Default.Stop()
		warp.SetBinary("")
	})
	warp.SetBinary(engine)
	oldWait := warpReadyWait
	warpReadyWait = 300 * time.Millisecond
	t.Cleanup(func() { warpReadyWait = oldWait })
	wireguard, ok := smartroute.ByID("warp-wg")
	if !ok {
		t.Fatal("no warp-wg candidate")
	}
	warp.SetProtocol(warp.ProtocolWG)
	if passed, _ := d.smartRouteWarpProbe(wireguard); passed {
		t.Fatal("an engine that is not a program passed the probe")
	}
	if got := warp.Protocol(); got != warp.ProtocolMasque {
		t.Fatalf("protocol after a failed probe = %q, want the user's masque", got)
	}
}
