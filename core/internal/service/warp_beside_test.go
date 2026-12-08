package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// besideNoTunnel starts WARP through Mozilla on "always" with an engine
// that runs but never gets a tunnel (a file that is not a program), as
// on a network where it is still searching.
func besideNoTunnel(t *testing.T) *Daemon {
	t.Helper()
	d, _, _ := sleepyEngine(t, 0)
	engine := filepath.Join(t.TempDir(), "aether")
	if err := os.WriteFile(engine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	warp.SetBinary(engine)
	t.Cleanup(func() {
		warp.Default.Stop()
		warp.SetBinary("")
		warpActive.Store(false)
		warpBeside.Store(false)
		_ = configureAPIRelay(config.Network{})
	})
	d.cfg.Network.WarpEnabled, d.cfg.Network.WarpAlways = true, true
	if err := configureAPIRelay(d.cfg.Network); err != nil {
		t.Fatal(err)
	}
	d.startBeside()
	if warp.Default.Way() != warp.ViaMozilla || warp.Default.Address() == "" {
		t.Fatalf("WARP not started through Mozilla: way=%q", warp.Default.Way())
	}
	return d
}

// Turning "always through WARP" off stops WARP through Mozilla also before
// it has a tunnel: it would otherwise search through Mozilla's session
// until the proxy is turned off.
func TestBesideWithoutTunnelStopsWhenAlwaysIsTurnedOff(t *testing.T) {
	d := besideNoTunnel(t)
	d.cfg.Network.WarpAlways = false
	if err := configureAPIRelay(d.cfg.Network); err != nil {
		t.Fatal(err)
	}
	if warp.Default.Address() != "" {
		t.Fatal("WARP through Mozilla still runs on Automatic")
	}
}

// useWarp never takes WARP through Mozilla for WARP: Mozilla would go
// through WARP that runs inside Mozilla's old session.
func TestUseWarpDoesNotReuseWarpThroughMozilla(t *testing.T) {
	d := besideNoTunnel(t)
	old := warpReadyWait
	warpReadyWait = 50 * time.Millisecond
	t.Cleanup(func() { warpReadyWait = old })
	_ = d.useWarp(context.Background(), d.cfg.Network, warpReadyWait)
	if warp.Default.Way() == warp.ViaMozilla {
		t.Fatal("useWarp waited on WARP through Mozilla")
	}
}

// A new connectBeside forgets the old run's flag: else warpReady of the new
// run would find it set and never route the WARP sites and calls through it.
func TestConnectBesideClearsTheOldRunsFlag(t *testing.T) {
	d := besideNoTunnel(t)
	warpBeside.Store(true) // the old run had a tunnel
	connect := func(context.Context) (*proxy.Controller, error) { return &proxy.Controller{}, nil }
	if _, err := d.connectBeside(context.Background(), connect); err != nil {
		t.Fatal(err)
	}
	if warpBeside.Load() {
		t.Fatal("warpBeside still set for a run without a tunnel")
	}
}

// "Always through WARP" waits warpBesideAfter for WARP's tunnel, not all of
// warpReadyWait, before Mozilla directly with WARP inside it.
func TestWarpAlwaysTriesBesideAfterItsCutoff(t *testing.T) {
	d := besideNoTunnel(t)
	warp.Default.Stop()
	oldWait, oldAfter := warpReadyWait, warpBesideAfter
	warpReadyWait, warpBesideAfter = 10*time.Second, 100*time.Millisecond
	t.Cleanup(func() { warpReadyWait, warpBesideAfter = oldWait, oldAfter })
	connect := func(context.Context) (*proxy.Controller, error) { return &proxy.Controller{}, nil }
	started := time.Now()
	if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Fatalf("waited %s for WARP before Mozilla directly", took)
	}
	if warp.Default.Way() != warp.ViaMozilla || warp.Default.Address() == "" {
		t.Fatalf("WARP not started through Mozilla: way=%q", warp.Default.Way())
	}
}

// When Mozilla does not connect directly either, WARP is waited for as
// before, and its search was not stopped by the try.
func TestWarpAlwaysKeepsWaitingForWarpWhenMozillaFails(t *testing.T) {
	d := besideNoTunnel(t)
	warp.Default.Stop()
	oldWait, oldAfter := warpReadyWait, warpBesideAfter
	warpReadyWait, warpBesideAfter = 400*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { warpReadyWait, warpBesideAfter = oldWait, oldAfter })
	connect := func(context.Context) (*proxy.Controller, error) { return nil, errors.New("blocked") }
	started := time.Now()
	if _, err := d.connectWithWarp(context.Background(), connect); err == nil {
		t.Fatal("connected without WARP or Mozilla")
	}
	if took := time.Since(started); took < 350*time.Millisecond {
		t.Fatalf("gave up on WARP after %s", took)
	}
	if warp.Default.Way() == warp.ViaMozilla {
		t.Fatal("WARP through Mozilla started without Mozilla")
	}
}
