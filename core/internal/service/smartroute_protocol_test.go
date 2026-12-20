package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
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
	if passed, _ := d.smartRouteWarpProbe(context.Background(), mozilla); !passed {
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
	if passed, _ := d.smartRouteWarpProbe(context.Background(), wireguard); passed {
		t.Fatal("an engine that is not a program passed the probe")
	}
	if got := warp.Protocol(); got != warp.ProtocolMasque {
		t.Fatalf("protocol after a failed probe = %q, want the user's masque", got)
	}
	if addr := warp.Default.Address(); addr != "" {
		t.Fatal("the probe's WireGuard engine still runs after the protocol was given back")
	}
}

// warp.SetProtocol only changes the next start: a WireGuard candidate stops
// the engine that runs MASQUE, so startWarp does not reuse it, and a
// settings pass (configureAPIRelay) keeps WireGuard while the candidate
// holds it. Giving the protocol back stops the WireGuard engine.
func TestSmartRouteWireGuardStopsTheMasqueEngine(t *testing.T) {
	d := startFakeWarp(t, "ready", time.Hour)
	d.cfg.Network.SmartRoute = true
	t.Cleanup(func() {
		smartRouteWG.Store(false)
		warp.SetProtocol(warp.ProtocolMasque)
		_ = configureAPIRelay(config.Network{})
	})
	if warp.Protocol() != warp.ProtocolMasque || warp.Default.Address() == "" {
		t.Fatal("no MASQUE engine running to start with")
	}
	if err := d.smartRouteUseWG(true); err != nil {
		t.Fatal(err)
	}
	if warp.Protocol() != warp.ProtocolWG || warp.Default.Address() != "" {
		t.Fatalf("protocol %q running=%t: the MASQUE engine was kept for WireGuard", warp.Protocol(), warp.Default.Address() != "")
	}
	if _, err := warp.Default.StartWith(t.TempDir(), ""); err != nil {
		t.Fatal(err)
	}
	if err := configureAPIRelay(d.config().Network); err != nil {
		t.Fatal(err)
	}
	if warp.Protocol() != warp.ProtocolWG || warp.Default.Address() == "" {
		t.Fatalf("protocol %q running=%t: a settings pass took WireGuard from the candidate", warp.Protocol(), warp.Default.Address() != "")
	}
	if err := d.smartRouteUseWG(false); err != nil {
		t.Fatal(err)
	}
	if warp.Protocol() != warp.ProtocolMasque || warp.Default.Address() != "" {
		t.Fatalf("protocol %q running=%t after giving it back", warp.Protocol(), warp.Default.Address() != "")
	}
}

// The probe runs on the wake's context: a wake that ended (the network
// changed, the user disconnected) does not wait out warpReadyWait.
func TestSmartRouteProbeEndsWithTheWake(t *testing.T) {
	d := newTestDaemon(t)
	engine := filepath.Join(t.TempDir(), "aether") // runs, never a tunnel
	if err := os.WriteFile(engine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	warp.SetBinary(engine)
	oldWait := warpReadyWait
	warpReadyWait = 10 * time.Second
	t.Cleanup(func() {
		warpReadyWait = oldWait
		warp.Default.Stop()
		warp.SetBinary("")
		warp.SetProtocol(warp.ProtocolMasque)
	})
	wireguard, _ := smartroute.ByID("warp-wg")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	if passed, _ := d.smartRouteWarpProbe(ctx, wireguard); passed {
		t.Fatal("a probe of an ended wake passed")
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Fatalf("the probe outlived its wake by %s", took)
	}
}
