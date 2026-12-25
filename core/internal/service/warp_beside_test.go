package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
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
		endBeside(config.Network{})
		warp.Default.Stop()
		warp.SetBinary("")
		warpActive.Store(false)
		_ = configureAPIRelay(config.Network{})
	})
	d.cfg.Network.WarpEnabled, d.cfg.Network.WarpAlways = true, true
	if err := configureAPIRelay(d.cfg.Network); err != nil {
		t.Fatal(err)
	}
	d.startBeside(false)
	if warp.Via.Way() != warp.ViaMozilla || warp.Via.Address() == "" {
		t.Fatalf("WARP not started through Mozilla: way=%q", warp.Via.Way())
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
	if warp.Via.Address() != "" {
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
	if warp.Via.Address() != "" || warp.Default.Address() == "" {
		t.Fatalf("useWarp kept WARP through Mozilla: via=%q direct=%q", warp.Via.Address(), warp.Default.Address())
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

func TestConnectBesideDoesNotStartViaAfterSettingsReplacement(t *testing.T) {
	d := raceEngine(t, "via", "")
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := d.connectBeside(context.Background(), func(context.Context) (*proxy.Controller, error) {
			close(entered)
			<-release
			return &proxy.Controller{}, nil
		})
		done <- err
	}()
	<-entered // direct connect is outside warpTransitionMu
	if _, err := d.changeSettings(func(c *config.Config) error {
		c.Network.WarpPath = config.WarpPathDirect
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	viaGeneration := warp.Via.Generation()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if warp.Via.Address() != "" || warp.Via.Generation() != viaGeneration {
		t.Fatalf("stale connect started WARP.Via: address=%q generation=%d, want unchanged %d", warp.Via.Address(), warp.Via.Generation(), viaGeneration)
	}
}

func TestSettleRaceDoesNotPublishAfterWARPRouteChangeDuringProof(t *testing.T) {
	cases := []struct {
		name   string
		change func(*config.Config)
	}{
		{"path", func(c *config.Config) { c.Network.WarpPath = config.WarpPathDirect }},
		{"protocol", func(c *config.Config) { c.Network.WarpProtocol = config.WarpProtocolWG }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := raceEngine(t, "plain", "")
			_, revision := d.warpSettingsSnapshot()
			if _, err := d.startWarpAtRevision(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := warp.Default.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			warpTransitionMu.Lock()
			gen := warpRaceGen.Add(1)
			warpRacing.Store(true)
			d.startBesideAtLocked(true, revision)
			directGen, viaGen := warp.Default.Generation(), warp.Via.Generation()
			change := d.networkChanges.Load()
			warpTransitionMu.Unlock()

			proofEntered, releaseProof, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			go func() {
				d.settleRace(ctx, gen, revision, change, d.config().Network, directGen, viaGen, time.Time{}, time.Second, time.Hour,
					func(*warp.Engine) bool { close(proofEntered); <-releaseProof; return true })
				close(done)
			}()
			<-proofEntered
			if _, err := d.changeSettings(func(c *config.Config) error {
				tc.change(c)
				return nil
			}, nil); err != nil {
				close(releaseProof)
				t.Fatal(err)
			}
			if _, current := d.warpSettingsSnapshot(); current == revision {
				close(releaseProof)
				t.Fatal("WARP route change did not advance the route revision")
			}
			close(releaseProof)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("stale race did not finish")
			}
			if warpBeside.Load() || beside() {
				t.Fatal("stale direct proof published a WARP sidecar")
			}
			if warpRacing.Load() {
				t.Fatal("settings replacement during proof left warpRacing set")
			}
		})
	}
}

func TestSettleRacePublishesAfterNonRouteSettingsSaveDuringProof(t *testing.T) {
	cases := []struct {
		name        string
		restartWake bool
		change      func(*config.Config)
	}{
		{"logging", false, func(c *config.Config) { c.Logging.Verbose = !c.Logging.Verbose }},
		{"shared relay", true, func(c *config.Config) { c.Network.SharedRelayEnabled = !c.Network.SharedRelayEnabled }},
		{"API relay", true, func(c *config.Config) {
			c.Network.APIRelay = "https://relay.example"
			c.Network.APIRelayEnabled = true
		}},
		{"proxy preferences", true, func(c *config.Config) {
			c.Proxy.Country = "US"
			c.Proxy.Transport = "h1"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, gen, revision, change, directGen, viaGen := startSettleRaceFixture(t)
			wakeCtx, cancelWake, _ := raceWakeContext(t, d)
			defer cancelWake()
			selection, stopSelection := d.whileNetwork(context.Background(), change)
			defer stopSelection()
			settingsRevision, raceGeneration := d.settingsRevision(), warpRaceGen.Load()
			proofEntered, releaseProof, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			go func() {
				d.settleRace(selection, gen, revision, change, d.config().Network, directGen, viaGen, time.Time{}, time.Second, time.Hour,
					func(*warp.Engine) bool { close(proofEntered); <-releaseProof; return true })
				close(done)
			}()
			<-proofEntered
			if _, err := d.changeSettings(func(c *config.Config) error {
				tc.change(c)
				return nil
			}, nil); err != nil {
				close(releaseProof)
				t.Fatal(err)
			}
			if d.settingsRevision() == settingsRevision {
				close(releaseProof)
				t.Fatal("settings save did not advance the dashboard revision")
			}
			if tc.restartWake {
				select {
				case <-wakeCtx.Done():
				default:
					close(releaseProof)
					t.Fatal("generic engine restart did not cancel the old wake context")
				}
			} else if err := wakeCtx.Err(); err != nil {
				close(releaseProof)
				t.Fatalf("logging-only save unexpectedly canceled the wake context: %v", err)
			}
			if err := selection.Err(); err != nil {
				close(releaseProof)
				t.Fatalf("non-route settings save canceled route-scoped proof: %v", err)
			}
			if _, current := d.warpSettingsSnapshot(); current != revision {
				close(releaseProof)
				t.Fatalf("non-route save changed WARP route revision from %d to %d", revision, current)
			}
			if warpRaceGen.Load() != raceGeneration || !warpRacing.Load() {
				close(releaseProof)
				t.Fatal("non-route save invalidated the in-flight WARP race")
			}
			close(releaseProof)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("current race did not finish after the non-route save")
			}
			if !beside() || besideEngine.Load() != warp.Default || warp.Via.Address() != "" || warpRacing.Load() {
				t.Fatal("non-route save invalidated or stranded the current WARP race")
			}
		})
	}
}

func TestRaceWarpCanceledAfterConnectDoesNotPublishWinner(t *testing.T) {
	d := raceEngine(t, "plain", "")
	ctx, cancel, engine := raceWakeContext(t, d)
	defer cancel()
	connected, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := d.raceWarp(ctx, d.config().Network, func(context.Context) (*proxy.Controller, error) {
			close(connected)
			<-release
			return &proxy.Controller{}, nil
		})
		done <- err
	}()
	select {
	case <-connected:
	case <-time.After(5 * time.Second):
		t.Fatal("direct connect did not reach the publication barrier")
	}
	directAddress, directGeneration := warp.Default.Address(), warp.Default.Generation()
	viaAddress, viaGeneration := warp.Via.Address(), warp.Via.Generation()
	active, udp := warpActive.Load(), proxy.WarpCarriesUDP()
	engine.stop() // the real stop invalidates this wake before the connect returns
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("engine stop did not cancel the wake context")
	}
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("canceled race did not finish")
	}
	if warpBeside.Load() || beside() || warpRacing.Load() || warp.Via.Address() != viaAddress ||
		warp.Via.Generation() != viaGeneration || warp.Default.Address() != directAddress ||
		warp.Default.Generation() != directGeneration || warpActive.Load() != active || proxy.WarpCarriesUDP() != udp {
		t.Fatal("stopped wake published a WARP winner or changed route/engine state after connect")
	}
}

func TestSettleRaceCanceledDuringProofDoesNotPublishWinner(t *testing.T) {
	d, gen, revision, change, directGen, viaGen := startSettleRaceFixture(t)
	ctx, cancel, _ := raceWakeContext(t, d)
	defer cancel()
	proofEntered, releaseProof, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		d.settleRace(ctx, gen, revision, change, d.config().Network, directGen, viaGen, time.Time{}, time.Second, time.Hour,
			func(*warp.Engine) bool { close(proofEntered); <-releaseProof; return true })
		close(done)
	}()
	select {
	case <-proofEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("race proof did not reach the publication barrier")
	}
	directAddress, viaAddress := warp.Default.Address(), warp.Via.Address()
	directGeneration, viaGeneration := warp.Default.Generation(), warp.Via.Generation()
	active, udp := warpActive.Load(), proxy.WarpCarriesUDP()
	d.networkChange(false)
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("network change did not cancel the whileNetwork wake")
	}
	close(releaseProof)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled proof did not finish")
	}
	if warpBeside.Load() || beside() || warpRacing.Load() || warp.Default.Address() != directAddress ||
		warp.Default.Generation() != directGeneration || warp.Via.Address() != viaAddress ||
		warp.Via.Generation() != viaGeneration || warpActive.Load() != active || proxy.WarpCarriesUDP() != udp {
		t.Fatal("network-canceled proof published a WARP winner or changed route/engine state")
	}
}

func TestSettleRaceAttemptInvalidationDuringProofDoesNotPublishWinner(t *testing.T) {
	cases := []struct {
		name       string
		invalidate func(*Daemon, *connectAttempt)
	}{
		{"timeout", func(d *Daemon, attempt *connectAttempt) { d.expireConnectAttempt(attempt) }},
		{"cancel", func(d *Daemon, attempt *connectAttempt) { d.cancelConnectAttempt(attempt) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, gen, revision, change, directGen, viaGen := startSettleRaceFixture(t)
			attempt := newRaceConnectAttempt(t, d)
			wakeCtx, cancelWake, _, err := d.wakeContextFor(d.currentEngine(), attempt)
			if err != nil {
				t.Fatal(err)
			}
			defer cancelWake()
			selection, stopSelection := d.whileNetwork(warpAttemptRaceSelectionContext(wakeCtx), change)
			defer stopSelection()

			proofEntered, releaseProof, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			defer func() {
				select {
				case <-releaseProof:
				default:
					close(releaseProof)
				}
			}()
			go func() {
				d.settleRace(selection, gen, revision, change, d.config().Network, directGen, viaGen, time.Time{}, time.Second, time.Hour,
					func(*warp.Engine) bool { close(proofEntered); <-releaseProof; return true })
				close(done)
			}()
			select {
			case <-proofEntered:
			case <-time.After(5 * time.Second):
				t.Fatal("race proof did not reach the publication barrier")
			}
			directAddress, directGeneration := warp.Default.Address(), warp.Default.Generation()
			viaAddress, viaGeneration := warp.Via.Address(), warp.Via.Generation()
			active, udp := warpActive.Load(), proxy.WarpCarriesUDP()
			tc.invalidate(d, attempt)
			if attempt.ctx.Err() == nil {
				t.Fatal("connect attempt was not invalidated")
			}
			if err := selection.Err(); err != nil {
				t.Fatalf("detached settlement context was canceled instead of retaining its attempt token: %v", err)
			}
			close(releaseProof)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("invalidated proof did not finish")
			}
			if warpBeside.Load() || beside() || warpRacing.Load() || warp.Default.Address() != directAddress ||
				warp.Default.Generation() != directGeneration || warp.Via.Address() != viaAddress ||
				warp.Via.Generation() != viaGeneration || warpActive.Load() != active || proxy.WarpCarriesUDP() != udp {
				t.Fatal("timeout/cancel-invalidated proof published a WARP winner or changed route/engine state")
			}
		})
	}
}

func TestRaceSelectionOutlivesSuccessfulConnectAttempt(t *testing.T) {
	gate := filepath.Join(t.TempDir(), "release-via")
	t.Setenv(fakeWarpGate, gate)
	d := raceEngine(t, "via-gated", "")
	e := d.currentEngine()
	attempt := newRaceConnectAttempt(t, d)
	ctx, cancel, _, err := d.wakeContextFor(e, attempt)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	controller, err := d.raceWarp(ctx, d.config().Network, func(context.Context) (*proxy.Controller, error) {
		return &proxy.Controller{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !d.runController(e, controller) {
		t.Fatal("connected controller was not installed")
	}
	d.markConnected(e, attempt)
	if d.ConnectPending() {
		t.Fatal("successful connection did not complete its connect attempt")
	}
	if warp.Via.Ready() || beside() {
		t.Fatal("gated WARP.Via became ready before markConnected")
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, func() bool { return beside() && besideEngine.Load() == warp.Via }) {
		t.Fatal("race selection was canceled with the successful connect attempt")
	}
}

func TestConnectAttemptTimeoutSerializesWithWarpFallbackPublication(t *testing.T) {
	t.Run("publisher validated first", func(t *testing.T) {
		d, n := readyActiveRaceWarp(t)
		attempt := newRaceConnectAttempt(t, d)
		e := d.currentEngine()
		ctx, cancel, _, err := d.wakeContextFor(e, attempt)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		validated, release := make(chan struct{}), make(chan struct{})
		ctx = context.WithValue(ctx, warpPublicationBarrierKey{}, func() {
			close(validated)
			<-release
		})
		published := make(chan bool, 1)
		go func() { published <- d.fallBackToWarpOnly(ctx, n) }()
		select {
		case <-validated:
		case <-time.After(5 * time.Second):
			t.Fatal("fallback did not reach the validated publication barrier")
		}
		timeoutStarted, timeoutDone := make(chan struct{}), make(chan struct{})
		go func() {
			close(timeoutStarted)
			d.expireConnectAttempt(attempt)
			close(timeoutDone)
		}()
		<-timeoutStarted // timeout cannot commit while the validated writer owns the transition lock
		if attempt.ctx.Err() != nil {
			t.Fatal("connect timeout committed before the writer released the publication lock")
		}
		close(release)
		if !<-published {
			t.Fatal("current fallback writer did not publish before timeout commit")
		}
		<-timeoutDone
		if !attempt.timedOut.Load() || !warpOnlyFallback.Load() {
			t.Fatal("timeout and fallback did not follow the lock order")
		}
	})

	t.Run("timeout invalidated first", func(t *testing.T) {
		d, n := readyActiveRaceWarp(t)
		attempt := newRaceConnectAttempt(t, d)
		e := d.currentEngine()
		ctx, cancel, _, err := d.wakeContextFor(e, attempt)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		active, udp := warpActive.Load(), proxy.WarpCarriesUDP()
		address, generation := warp.Default.Address(), warp.Default.Generation()

		warpTransitionMu.Lock()
		d.mu.Lock()
		d.expireConnectAttemptLocked(attempt)
		d.mu.Unlock()
		started, published := make(chan struct{}), make(chan bool, 1)
		go func() {
			close(started)
			published <- d.fallBackToWarpOnly(ctx, n)
		}()
		<-started // stale writer waits behind the timeout's committed invalidation
		warpTransitionMu.Unlock()
		if <-published {
			t.Fatal("timed-out attempt published WARP fallback")
		}
		if !attempt.timedOut.Load() || warpActive.Load() != active || warpOnlyFallback.Load() ||
			proxy.WarpCarriesUDP() != udp || warp.Default.Address() != address || warp.Default.Generation() != generation {
			t.Fatal("stale fallback changed route, flags, or engine after timeout commit")
		}
	})
}

func TestRecheckWarpDirectDoesNotStartViaAfterSettingsReplacement(t *testing.T) {
	d := raceEngine(t, "plain", "")
	_, revision := d.warpSettingsSnapshot()
	if _, err := d.startWarpAtRevision(context.Background(), revision); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := warp.Default.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	d.besideOn(warp.Default)
	warpRecheck.mu.Lock()
	oldRecheckAt := warpRecheck.at
	warpRecheck.at = time.Time{}
	warpRecheck.mu.Unlock()
	t.Cleanup(func() { warpRecheck.mu.Lock(); warpRecheck.at = oldRecheckAt; warpRecheck.mu.Unlock() })
	oldCarries := warpCarries
	proofEntered, releaseProof, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	warpCarries = func(*warp.Engine) bool { close(proofEntered); <-releaseProof; return false }
	t.Cleanup(func() { warpCarries = oldCarries })
	go func() {
		d.recheckWarpDirect()
		close(done)
	}()
	<-proofEntered
	if _, err := d.changeSettings(func(c *config.Config) error {
		c.Network.WarpPath = config.WarpPathDirect
		return nil
	}, nil); err != nil {
		close(releaseProof)
		t.Fatal(err)
	}
	viaGeneration := warp.Via.Generation()
	close(releaseProof)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stale recheck did not finish")
	}
	if warpBeside.Load() || besideEngine.Load() != nil || warp.Via.Address() != "" || warp.Via.Generation() != viaGeneration {
		t.Fatal("stale direct proof restored or changed the retired WARP sidecar")
	}
}

func startSettleRaceFixture(t *testing.T) (*Daemon, uint64, uint64, uint64, uint64, uint64) {
	t.Helper()
	d := raceEngine(t, "plain", "")
	_, revision := d.warpSettingsSnapshot()
	if _, err := d.startWarpAtRevision(context.Background(), revision); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := warp.Default.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	warpTransitionMu.Lock()
	gen := warpRaceGen.Add(1)
	warpRacing.Store(true)
	d.startBesideAtLocked(true, revision)
	directGen, viaGen := warp.Default.Generation(), warp.Via.Generation()
	change := d.networkChanges.Load()
	warpTransitionMu.Unlock()
	return d, gen, revision, change, directGen, viaGen
}

func TestSettleRacePublishesCurrentDirectWinner(t *testing.T) {
	d, gen, revision, change, directGen, viaGen := startSettleRaceFixture(t)
	done := make(chan struct{})
	go func() {
		d.settleRace(context.Background(), gen, revision, change, d.config().Network, directGen, viaGen, time.Time{}, time.Second, time.Millisecond,
			func(*warp.Engine) bool { return true })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("current race did not settle")
	}
	if !beside() || besideEngine.Load() != warp.Default || warp.Via.Address() != "" {
		t.Fatal("current direct winner was not published or WARP.Via was not stopped")
	}
}

func TestSettleRaceTimeoutStopsUnreadyDirectEngine(t *testing.T) {
	d, gen, revision, change, directGen, viaGen := startSettleRaceFixture(t)
	done := make(chan struct{})
	go func() {
		d.settleRace(context.Background(), gen, revision, change, d.config().Network, directGen, viaGen, time.Time{}, 0, 0,
			func(*warp.Engine) bool { return false })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("race timeout did not settle")
	}
	if warp.Default.Address() != "" || warpBeside.Load() {
		t.Fatal("current timeout did not stop WARP directly without publishing a winner")
	}
}

func TestWarpReadyIgnoresStaleRunToken(t *testing.T) {
	d := raceEngine(t, "ready", "")
	warp.SetOnReady(nil)
	t.Cleanup(func() { warp.SetOnReady(d.warpReady) })
	_, revision := d.warpSettingsSnapshot()
	if _, err := warp.Via.StartViaRevision(warpDir(), "127.0.0.1:1", revision); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := warp.Via.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	staleGeneration := warp.Via.Generation()
	warp.Via.Stop()
	if _, err := warp.Via.StartViaRevision(warpDir(), "127.0.0.1:1", revision); err != nil {
		t.Fatal(err)
	}
	if err := warp.Via.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	d.warpReady(warp.Via, staleGeneration, revision)
	if warpBeside.Load() {
		t.Fatal("an old WARP.Via run published itself as the sidecar")
	}
	d.warpReady(warp.Via, warp.Via.Generation(), revision)
	if !warpBeside.Load() {
		t.Fatal("current WARP.Via run did not publish as the sidecar")
	}
}

type warpReadyRaceProfile struct {
	stubProfile
	operatorEntered chan struct{}
	releaseOperator chan struct{}
	readyWrites     chan [2]string
}

func (p *warpReadyRaceProfile) NetworkOperator(ctx context.Context, _ func(context.Context, string) ([]byte, error)) (string, string, string) {
	close(p.operatorEntered)
	select {
	case <-p.releaseOperator:
		return "old-network-operator", "Old operator", "IR"
	case <-ctx.Done():
		return "", "", ""
	}
}

func (*warpReadyRaceProfile) NetworkNeeded(string, string) bool  { return false }
func (*warpReadyRaceProfile) NetworkNote(string, string)         {}
func (*warpReadyRaceProfile) NetworkStart(string, string) string { return "" }

func (p *warpReadyRaceProfile) NetworkReady(_, key, tunnel string) {
	p.readyWrites <- [2]string{key, tunnel}
}

func TestWarpReadyRejectsMemoryWriteAfterNetworkChange(t *testing.T) {
	for _, tc := range []struct {
		name, mode, path string
		via              bool
	}{
		{name: "Default memory", mode: "plain", path: config.WarpPathDirect},
		{name: "Via sidecar", mode: "via", path: config.WarpPathMozilla, via: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := raceEngine(t, tc.mode, tc.path)
			warp.SetOnReady(nil)
			t.Cleanup(func() { warp.SetOnReady(d.warpReady) })
			_, revision := d.warpSettingsSnapshot()
			e := warp.Default
			if tc.via {
				e = warp.Via
				if _, err := e.StartViaRevision(warpDir(), "127.0.0.1:1", revision); err != nil {
					t.Fatal(err)
				}
			} else if _, err := d.startWarpAtRevision(context.Background(), revision); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := e.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			generation := e.Generation()
			profile := &warpReadyRaceProfile{
				operatorEntered: make(chan struct{}),
				releaseOperator: make(chan struct{}),
				readyWrites:     make(chan [2]string, 1),
			}
			evasion.Register(profile)
			t.Cleanup(func() { evasion.Register(nil) })
			d.forgetOperator()
			d.mu.Lock()
			d.off = false
			d.mu.Unlock()
			done := make(chan struct{})
			go func() {
				d.warpReady(e, generation, revision)
				close(done)
			}()
			select {
			case <-profile.operatorEntered: // validated before entering operator lookup
			case <-time.After(5 * time.Second):
				t.Fatal("warpReady did not reach the operator lookup barrier")
			}
			change := d.networkChanges.Load()
			d.networkChange(false)
			if d.networkChanges.Load() != change+1 || !e.IsCurrentGeneration(generation) {
				t.Fatal("network-change commit did not leave the callback's WARP run current")
			}
			close(profile.releaseOperator)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("stale warpReady callback did not finish")
			}
			select {
			case write := <-profile.readyWrites:
				t.Fatalf("stale callback remembered way %q for operator %q after network change", write[1], write[0])
			default:
			}
			if tc.via && warpBeside.Load() {
				t.Fatal("stale callback published the Via sidecar after network change")
			}
		})
	}
}

func TestSettingsCommitDirectStopsViaSidecar(t *testing.T) {
	d := raceEngine(t, "via", "")
	_, revision := d.warpSettingsSnapshot()
	if _, err := warp.Via.StartViaRevision(warpDir(), "127.0.0.1:1", revision); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := warp.Via.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	besideEngine.Store(warp.Via)
	warpBeside.Store(true)
	if err := configureAPIRelay(d.config().Network); err != nil {
		t.Fatal(err)
	}
	if warp.Via.Address() == "" || !beside() {
		t.Fatal("test setup did not publish an active WARP.Via sidecar")
	}
	if _, err := d.changeSettings(func(c *config.Config) error {
		c.Network.WarpPath = config.WarpPathDirect
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if warp.Via.Address() != "" || warpBeside.Load() || besideEngine.Load() != nil {
		t.Fatal("Auto-to-Direct commit left WARP.Via or sidecar route state active")
	}
}

func TestRaceWarpRejectsModeChangedBeforeEndingSidecar(t *testing.T) {
	d := raceEngine(t, "ready", "")
	warp.SetOnReady(nil)
	t.Cleanup(func() { warp.SetOnReady(d.warpReady) })
	_, revision := d.warpSettingsSnapshot()
	if _, err := warp.Via.StartViaRevision(warpDir(), "127.0.0.1:1", revision); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := warp.Via.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	warpBeside.Store(true)
	besideEngine.Store(warp.Via)
	oldNetwork := d.config().Network
	if _, err := d.changeSettings(func(c *config.Config) error {
		c.Network.WarpPath = config.WarpPathDirect
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
	if _, currentRevision := d.warpSettingsSnapshot(); currentRevision == revision {
		t.Fatal("settings replacement did not advance the WARP route revision")
	}
	if warp.Via.Address() != "" || warpBeside.Load() || besideEngine.Load() != nil {
		t.Fatal("Auto-to-Direct settings commit did not retire the active sidecar")
	}
	viaGeneration, viaAddress := warp.Via.Generation(), warp.Via.Address()
	_, err := d.raceWarp(context.Background(), oldNetwork, func(context.Context) (*proxy.Controller, error) {
		return &proxy.Controller{}, nil
	})
	if err == nil {
		t.Fatal("raceWarp accepted its replaced mode")
	}
	if warp.Via.Address() != viaAddress || warp.Via.Generation() != viaGeneration || warpBeside.Load() || besideEngine.Load() != nil {
		t.Fatal("stale raceWarp changed sidecar state after the settings commit")
	}
}

// The race (network.warp_path auto) returns Mozilla's direct session at
// once, without waiting for a tunnel, and starts WARP through Mozilla beside
// the direct search.
func TestWarpRaceReturnsMozillaAtOnce(t *testing.T) {
	d := besideNoTunnel(t)
	endBeside(d.cfg.Network)
	oldWait := warpReadyWait
	warpReadyWait = 10 * time.Second
	t.Cleanup(func() { warpReadyWait = oldWait })
	want := &proxy.Controller{}
	connect := func(context.Context) (*proxy.Controller, error) { return want, nil }
	started := time.Now()
	if c, err := d.connectWithWarp(context.Background(), connect); err != nil || c != want {
		t.Fatalf("c=%p err=%v", c, err)
	}
	if took := time.Since(started); took > 3*time.Second {
		t.Fatalf("waited %s for WARP before Mozilla directly", took)
	}
	if warp.Via.Address() == "" || warp.Default.Address() == "" {
		t.Fatalf("not racing: via=%q direct=%q", warp.Via.Address(), warp.Default.Address())
	}
}

// When Mozilla does not connect directly, the race waits for WARP directly
// alone, and never starts WARP through Mozilla.
func TestWarpRaceKeepsWaitingForWarpWhenMozillaFails(t *testing.T) {
	d := besideNoTunnel(t)
	endBeside(d.cfg.Network)
	oldWait := warpReadyWait
	warpReadyWait = 400 * time.Millisecond
	t.Cleanup(func() { warpReadyWait = oldWait })
	connect := func(context.Context) (*proxy.Controller, error) { return nil, errors.New("blocked") }
	started := time.Now()
	if _, err := d.connectWithWarp(context.Background(), connect); err == nil {
		t.Fatal("connected without WARP or Mozilla")
	}
	if took := time.Since(started); took < 350*time.Millisecond {
		t.Fatalf("gave up on WARP after %s", took)
	}
	if warp.Via.Address() != "" {
		t.Fatal("WARP through Mozilla started without Mozilla")
	}
}

// raceEngine runs the fake engine (mode "plain" or "via") on "always
// through WARP" with network.warp_path path.
func raceEngine(t *testing.T, mode, path string) *Daemon {
	t.Helper()
	d, _, _ := sleepyEngine(t, 0)
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeWarp, mode)
	warp.SetBinary(bin)
	dir := t.TempDir()
	warpDirPath.Store(&dir)
	oldPoll, oldCarries := warpRacePoll, warpCarries
	warpRacePoll = 20 * time.Millisecond
	warpCarries = func(*warp.Engine) bool { return true } // the fake engine carries nothing
	t.Cleanup(func() {
		warpCarries = oldCarries
		endBeside(config.Network{})
		warp.Default.Stop()
		warp.SetBinary("")
		warpActive.Store(false)
		warpRacePoll = oldPoll
		warpDirPath.Store(new(string))
		_ = configureAPIRelay(config.Network{})
	})
	d.cfg.Network.WarpEnabled, d.cfg.Network.WarpAlways, d.cfg.Network.WarpPath = true, true, path
	if err := configureAPIRelay(d.cfg.Network); err != nil {
		t.Fatal(err)
	}
	return d
}

func raceWakeContext(t *testing.T, d *Daemon) (context.Context, context.CancelFunc, *proxyEngine) {
	t.Helper()
	e := d.currentEngine()
	if e == nil {
		t.Fatal("race fixture has no current proxy engine")
	}
	ctx, cancel, _, err := d.wakeContextFor(e, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ctx, cancel, e
}

func newRaceConnectAttempt(t *testing.T, d *Daemon) *connectAttempt {
	t.Helper()
	warpTransitionMu.Lock()
	d.mu.Lock()
	attempt := d.replaceConnectAttemptLocked(d.cfg.Network)
	d.mu.Unlock()
	warpTransitionMu.Unlock()
	t.Cleanup(func() { d.cancelConnectAttempt(attempt) })
	return attempt
}

func readyActiveRaceWarp(t *testing.T) (*Daemon, config.Network) {
	t.Helper()
	d := raceEngine(t, "plain", config.WarpPathDirect)
	t.Cleanup(func() {
		warpOnlyFallback.Store(false)
		warpOnlyFallbackAt.Store(0)
	})
	warpOnlyFallback.Store(false)
	cfg, revision := d.warpSettingsSnapshot()
	if err := configureAPIRelay(cfg.Network); err != nil {
		t.Fatal(err)
	}
	if _, err := d.startWarpAtRevision(context.Background(), revision); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := warp.Default.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.activateWarpForWake(context.Background(), cfg.Network, revision, warp.Default.Generation()); err != nil {
		t.Fatal(err)
	}
	return d, cfg.Network
}

// waitFor reports whether ok holds within wait.
func waitFor(wait time.Duration, ok func() bool) bool {
	deadline := time.Now().Add(wait)
	for !ok() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// The first engine with a tunnel carries the calls beside Mozilla, the
// other stops: through Mozilla where WARP's gateways are blocked, WARP
// directly where only it gets a tunnel.
func TestWarpRaceFirstTunnelWins(t *testing.T) {
	for _, tc := range []struct {
		mode          string
		winner, loser *warp.Engine
	}{
		{"via", warp.Via, warp.Default},
		{"plain", warp.Default, warp.Via},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			d := raceEngine(t, tc.mode, "")
			log := &lockedLog{}
			logx.SetOutput(log)
			t.Cleanup(func() { logx.SetOutput(io.Discard) })
			connect := func(context.Context) (*proxy.Controller, error) { return &proxy.Controller{}, nil }
			if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
				t.Fatal(err)
			}
			if !waitFor(5*time.Second, func() bool { return beside() && besideEngine.Load() == tc.winner }) {
				t.Fatalf("no winner: beside=%t", beside())
			}
			// The calls go to the winner's port: WARP directly winning once
			// sent them to the stopped engine through Mozilla (no port).
			want := "socks=" + tc.winner.Address()
			routed := func() bool {
				for _, line := range strings.Split(log.String(), "\n") {
					if strings.Contains(line, "(calls)") && strings.HasSuffix(line, want) {
						return true
					}
				}
				return false
			}
			if !waitFor(5*time.Second, routed) {
				t.Fatalf("calls not routed to the winner %q:\n%s", want, log.String())
			}
			if !waitFor(5*time.Second, func() bool { return tc.loser.Address() == "" }) {
				t.Fatal("the loser still runs")
			}
			if warpActive.Load() || !proxy.WarpCarriesUDP() {
				t.Fatalf("calls not through WARP: active=%t udp=%t", warpActive.Load(), proxy.WarpCarriesUDP())
			}
		})
	}
}

// WARP directly with a tunnel that carries no request never wins the race:
// on SIM it got one, the calls went to it, and none connected.
func TestWarpRaceSkipsATunnelThatCarriesNothing(t *testing.T) {
	d := raceEngine(t, "plain", "")
	warpCarries = func(*warp.Engine) bool { return false }
	connect := func(context.Context) (*proxy.Controller, error) { return &proxy.Controller{}, nil }
	if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, warp.Default.Ready) {
		t.Fatal("WARP directly got no tunnel")
	}
	time.Sleep(200 * time.Millisecond)
	if beside() {
		t.Fatalf("won by an engine that carries nothing: %q", besideEngine.Load().Way())
	}
}

// WARP directly ready before Mozilla but carrying nothing is not proved
// again at once by the race: the proof takes seconds, in which WARP through
// Mozilla could not win.
func TestWarpRaceDoesNotProveATunnelTwiceAtOnce(t *testing.T) {
	d := raceEngine(t, "plain", "")
	var proofs atomic.Int32
	warpCarries = func(*warp.Engine) bool { proofs.Add(1); return false }
	connect := func(context.Context) (*proxy.Controller, error) {
		waitFor(5*time.Second, warp.Default.Ready)
		return &proxy.Controller{}, nil
	}
	if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := proofs.Load(); n != 1 {
		t.Fatalf("proofs=%d, want 1", n)
	}
}

// The WARP page's test, while an engine carries the calls beside Mozilla,
// goes through that engine and starts no other: WARP directly started for
// it on SIM waited minutes while the calls worked.
func TestWarpTestUsesTheEngineBesideMozilla(t *testing.T) {
	d := raceEngine(t, "via", config.WarpPathMozilla)
	oldWait := warpReadyWait
	warpReadyWait = 300 * time.Millisecond
	t.Cleanup(func() { warpReadyWait = oldWait })
	connect := func(context.Context) (*proxy.Controller, error) { return &proxy.Controller{}, nil }
	if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, beside) {
		t.Fatal("WARP through Mozilla not beside")
	}
	s := &dashboardServer{d: d}
	rec := httptest.NewRecorder()
	s.handleWarpTest(rec, httptest.NewRequest(http.MethodPost, "/api/warp/test", nil))
	if warp.Default.Address() != "" {
		t.Fatal("the test started WARP directly")
	}
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "did not connect in time") {
		t.Fatalf("answer %d %s", rec.Code, rec.Body.String())
	}
}

// A network change during WARP directly's proof (seconds) leaves the race
// without a winner: the tunnel was the old network's.
func TestWarpRaceProofDoesNotOutliveTheNetwork(t *testing.T) {
	d := raceEngine(t, "plain", "")
	warpCarries = func(*warp.Engine) bool { d.networkChange(false); return true }
	connect := func(context.Context) (*proxy.Controller, error) { return &proxy.Controller{}, nil }
	if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, warp.Default.Ready) {
		t.Fatal("WARP directly got no tunnel")
	}
	time.Sleep(200 * time.Millisecond)
	if beside() {
		t.Fatal("won after the network changed")
	}
}

func TestStaleWakeWarpWritersCannotPublishAfterNetworkChange(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *Daemon, config.Network)
		write func(*Daemon, context.Context, config.Network) bool
	}{
		{name: "fallback", write: func(d *Daemon, ctx context.Context, n config.Network) bool {
			return d.fallBackToWarpOnly(ctx, n)
		}},
		{name: "clear fallback", setup: func(t *testing.T, d *Daemon, n config.Network) {
			warpOnlyFallback.Store(true)
			if err := configureAPIRelay(n); err != nil {
				t.Fatal(err)
			}
			warpActive.Store(true)
			if err := configureAPIRelay(n); err != nil {
				t.Fatal(err)
			}
		}, write: func(d *Daemon, ctx context.Context, n config.Network) bool {
			d.clearWarpFallback(ctx, n)
			return false
		}},
		{name: "expire fallback", setup: func(t *testing.T, d *Daemon, n config.Network) {
			warpOnlyFallback.Store(true)
			if err := configureAPIRelay(n); err != nil {
				t.Fatal(err)
			}
			warpActive.Store(true)
			if err := configureAPIRelay(n); err != nil {
				t.Fatal(err)
			}
			warpOnlyFallbackAt.Store(time.Now().Add(-warpFallbackRetry - time.Second).UnixNano())
		}, write: func(d *Daemon, ctx context.Context, n config.Network) bool {
			d.expireWarpFallback(ctx, n)
			return false
		}},
		{name: "drop", write: func(d *Daemon, ctx context.Context, n config.Network) bool {
			d.dropWarp(ctx, n)
			return false
		}},
		{name: "reset", write: func(d *Daemon, ctx context.Context, n config.Network) bool {
			d.resetWarp(ctx, n, "stale network wake", true)
			return false
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, n := readyActiveRaceWarp(t)
			if tc.setup != nil {
				tc.setup(t, d, n)
			}
			change := d.networkChanges.Load()
			stale := warpNetworkContext(context.Background(), change)
			warpTransitionMu.Lock()
			d.commitNetworkChangeLocked(false)
			active, fallback, udp := warpActive.Load(), warpOnlyFallback.Load(), proxy.WarpCarriesUDP()
			directAddress, directGeneration := warp.Default.Address(), warp.Default.Generation()
			viaAddress, viaGeneration := warp.Via.Address(), warp.Via.Generation()
			besideFlag, besideEngineBefore := warpBeside.Load(), besideEngine.Load()
			started, done := make(chan struct{}), make(chan bool, 1)
			go func() {
				close(started)
				done <- tc.write(d, stale, n)
			}()
			<-started // the writer contends while the invalidation still owns the lock
			warpTransitionMu.Unlock()
			if <-done {
				t.Fatal("stale fallback writer reported a successful transition")
			}
			if warpActive.Load() != active || warpOnlyFallback.Load() != fallback || proxy.WarpCarriesUDP() != udp ||
				warp.Default.Address() != directAddress || warp.Default.Generation() != directGeneration ||
				warp.Via.Address() != viaAddress || warp.Via.Generation() != viaGeneration ||
				warpBeside.Load() != besideFlag || besideEngine.Load() != besideEngineBefore {
				t.Fatal("stale WARP writer changed a route, flag, or engine after network-change commit")
			}
		})
	}
}

// network.warp_path direct never starts WARP through Mozilla, and sends
// Mozilla through WARP; mozilla never waits for WARP directly.
func TestWarpPathPicksOneWay(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		d := raceEngine(t, "plain", config.WarpPathDirect)
		var throughWarp []bool
		connect := func(context.Context) (*proxy.Controller, error) {
			throughWarp = append(throughWarp, warpActive.Load())
			return &proxy.Controller{}, nil
		}
		if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
			t.Fatal(err)
		}
		if len(throughWarp) != 1 || !throughWarp[0] || warp.Via.Address() != "" {
			t.Fatalf("connects (through WARP?)=%v via=%q", throughWarp, warp.Via.Address())
		}
	})
	t.Run("mozilla", func(t *testing.T) {
		d := raceEngine(t, "via", config.WarpPathMozilla)
		connect := func(context.Context) (*proxy.Controller, error) { return &proxy.Controller{}, nil }
		if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
			t.Fatal(err)
		}
		if !waitFor(5*time.Second, func() bool { return beside() && besideEngine.Load() == warp.Via }) || warp.Default.Address() != "" {
			t.Fatalf("beside=%t direct=%q", beside(), warp.Default.Address())
		}
	})
}

// On warp_path direct, after a network where Mozilla went directly
// (warpActive unset), "always" reaches Mozilla through WARP once WARP has
// a tunnel on the new network.
func TestWarpAlwaysGoesThroughWarpOnTheNewNetwork(t *testing.T) {
	d := raceEngine(t, "plain", config.WarpPathDirect)
	old := networkSettleSteps
	networkSettleSteps = []time.Duration{0}
	t.Cleanup(func() { networkSettleSteps = old })
	oldReconnect := reconnectSession
	t.Cleanup(func() { reconnectSession = oldReconnect })
	var throughWarp []bool
	reconnectSession = func(*proxy.Controller) error { throughWarp = append(throughWarp, warpActive.Load()); return nil }
	e := d.currentEngine()
	d.reconnectOnNewNetwork(e, e.currentController(), d.networkChanges.Load(), true)
	if len(throughWarp) != 1 || !throughWarp[0] {
		t.Fatalf("reconnects (through WARP?)=%v", throughWarp)
	}
}

// The engine through Mozilla is refused WARP's gateway ports Mozilla does
// not connect to at once, without Mozilla's round trip.
func TestMozillaOnlyRefusesPortsMozillaDoesNotCarry(t *testing.T) {
	m := mozillaOnly{newTestDaemon(t)}
	for _, port := range []string{"500", "1701", "4500", "4443", "8095"} {
		if _, err := m.OpenTunnel("162.159.198.1:" + port); !errors.Is(err, errViaPort) {
			t.Fatalf("port %s: err=%v", port, err)
		}
	}
	if _, err := m.OpenTunnel("162.159.198.1:443"); errors.Is(err, errViaPort) {
		t.Fatal("443 refused")
	}
}

// On a network where WARP got a tunnel directly before (the modem, where
// Mozilla directly waits out its deadline), the race lets WARP go first:
// Mozilla is reached through it, never tried directly.
func TestWarpRaceLetsRememberedWarpGoFirst(t *testing.T) {
	d := raceEngine(t, "plain", "")
	evasion.NetworkMemory().Ready(warpDir(), d.operator(context.Background()).key, "plain")
	var throughWarp []bool
	connect := func(context.Context) (*proxy.Controller, error) {
		throughWarp = append(throughWarp, warpActive.Load())
		return &proxy.Controller{}, nil
	}
	if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
		t.Fatal(err)
	}
	if len(throughWarp) != 1 || !throughWarp[0] || warp.Via.Address() != "" {
		t.Fatalf("connects (through WARP?)=%v via=%q", throughWarp, warp.Via.Address())
	}
}

// lockedLog is the core's log for a test, written from several goroutines.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// udpRelay is a SOCKS5 proxy for one UDP association whose relay echoes
// each packet back when answer is set, and drops it otherwise.
func udpRelay(t *testing.T, answer bool) string {
	t.Helper()
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if answer { // the header names the destination, as a reply names its source
				_, _ = relay.WriteToUDP(buf[:n], from)
			}
		}
	}()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
			return
		}
		_, _ = conn.Write([]byte{5, 0})
		if _, err := io.ReadFull(conn, make([]byte, 10)); err != nil {
			return
		}
		port := relay.LocalAddr().(*net.UDPAddr).Port
		_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
		_, _ = io.Copy(io.Discard, conn)
	}()
	return ln.Addr().String()
}

// The proof that WARP directly carries calls passes on an answer to UDP
// through its SOCKS5 port, and fails on silence when its time is up.
func TestUDPAnsweredThroughTheEnginesSOCKS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := udpAnswered(ctx, udpRelay(t, true)); err != nil {
		t.Fatalf("answered relay: %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	started := time.Now()
	if err := udpAnswered(ctx, udpRelay(t, false)); err == nil {
		t.Fatal("a silent relay passed")
	}
	if took := time.Since(started); took > time.Second {
		t.Fatalf("waited %s past its time", took)
	}
}

// udpOnlySOCKS serves SOCKS5 as WARP directly did on the modem log: UDP
// ASSOCIATE answers (every packet is echoed), CONNECT gets "general SOCKS
// server failure" unless tcp is set.
func udpOnlySOCKS(t *testing.T, tcp bool, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				b := make([]byte, 262)
				if _, err := io.ReadFull(c, b[:2]); err != nil {
					return
				}
				if _, err := io.ReadFull(c, b[:b[1]]); err != nil {
					return
				}
				c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, b[:4]); err != nil {
					return
				}
				cmd, n := b[1], map[byte]int{1: 6, 4: 18}[b[3]]
				if b[3] == 3 {
					io.ReadFull(c, b[:1])
					n = int(b[0]) + 2
				}
				if _, err := io.ReadFull(c, b[:n]); err != nil {
					return
				}
				switch {
				case cmd == 1 && tcp:
					time.Sleep(delay)
					c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
					io.Copy(io.Discard, c)
				case cmd == 1:
					c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
				case cmd == 3:
					u, err := net.ListenPacket("udp", "127.0.0.1:0")
					if err != nil {
						return
					}
					defer u.Close()
					p := u.LocalAddr().(*net.UDPAddr).Port
					c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(p >> 8), byte(p)})
					go func() {
						buf := make([]byte, 1500)
						for {
							m, from, err := u.ReadFrom(buf)
							if err != nil {
								return
							}
							time.Sleep(delay)
							u.WriteTo(buf[:m], from)
						}
					}()
					io.Copy(io.Discard, c)
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

// WARP directly that carries UDP but no TCP does not win the race: the
// WARP sites would each fail through it (modem log, 01:52).
func TestCarriesBothNeedsTCP(t *testing.T) {
	if carriesBoth(udpOnlySOCKS(t, false, 0)) {
		t.Fatal("UDP alone proved WARP directly")
	}
	if !carriesBoth(udpOnlySOCKS(t, true, 0)) {
		t.Fatal("UDP and TCP did not prove WARP directly")
	}
}

// UDP and TCP each get all of the proof's time: an answer that comes late
// on one leaves the other its time (a slow UDP answer on SIM).
func TestCarriesBothGivesUDPAndTCPTheirOwnTime(t *testing.T) {
	old := warpProofWait
	warpProofWait = 500 * time.Millisecond
	t.Cleanup(func() { warpProofWait = old })
	if !carriesBoth(udpOnlySOCKS(t, true, 300*time.Millisecond)) {
		t.Fatal("UDP and TCP each 300 ms late failed a 500 ms proof")
	}
}

// WARP directly that won the race and later carries no TCP is proved again
// when a WARP site fails through it, at most every warpRecheckEvery; when
// it fails, WARP through Mozilla takes the WARP sites and calls.
func TestWarpDirectThatStopsCarryingGivesWayToWarpThroughMozilla(t *testing.T) {
	d := raceEngine(t, "plain", "")
	t.Cleanup(func() { warpRecheck.mu.Lock(); warpRecheck.at = time.Time{}; warpRecheck.mu.Unlock() })
	connect := func(context.Context) (*proxy.Controller, error) { return &proxy.Controller{}, nil }
	if _, err := d.connectWithWarp(context.Background(), connect); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, func() bool { return beside() && besideEngine.Load() == warp.Default }) {
		t.Fatal("WARP directly did not win")
	}
	var proofs atomic.Int32
	warpCarries = func(*warp.Engine) bool { proofs.Add(1); return false }
	t.Setenv(fakeWarp, "ready") // WARP through Mozilla gets a tunnel
	d.recheckWarpDirect()
	d.recheckWarpDirect() // within warpRecheckEvery: no second proof
	if proofs.Load() != 1 {
		t.Fatalf("proved %d times, want 1", proofs.Load())
	}
	if warp.Default.Address() != "" {
		t.Fatal("WARP directly still runs after it failed its proof")
	}
	if !waitFor(5*time.Second, func() bool { return beside() && besideEngine.Load() == warp.Via }) {
		t.Fatalf("WARP through Mozilla did not take over: beside=%t", beside())
	}
}

// Off the race's mode (network.warp_path direct or mozilla), a WARP site's
// failure never stops WARP directly.
func TestWarpRecheckOnlyOnTheRacesMode(t *testing.T) {
	d := raceEngine(t, "plain", config.WarpPathDirect)
	t.Cleanup(func() { warpRecheck.mu.Lock(); warpRecheck.at = time.Time{}; warpRecheck.mu.Unlock() })
	if _, err := d.startWarp(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !waitFor(5*time.Second, warp.Default.Ready) {
		t.Fatal("no tunnel")
	}
	d.besideOn(warp.Default)
	var proofs atomic.Int32
	warpCarries = func(*warp.Engine) bool { proofs.Add(1); return false }
	d.recheckWarpDirect()
	if proofs.Load() != 0 || warp.Default.Address() == "" {
		t.Fatalf("proved %d times on path=direct", proofs.Load())
	}
}
