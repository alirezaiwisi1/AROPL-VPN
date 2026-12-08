package service

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// sleepyEngine is an engine whose wake only installs a new (empty)
// controller, counting wakes.
func sleepyEngine(t *testing.T, idleSleep time.Duration) (*Daemon, *proxyEngine, *atomic.Int32) {
	t.Helper()
	d := newTestDaemon(t)
	cfg := d.config()
	cfg.Proxy.IdleSleep = config.Duration(idleSleep)
	if _, err := d.updateSettings(cfg, nil); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &proxyEngine{controller: &proxy.Controller{}, listener: ln}
	e.routed = proxy.NewRoutedOpener(&engineUpstream{d: d, engine: e})
	t.Cleanup(func() { _ = ln.Close(); e.routed.Close() })
	e.idle.touch()
	d.mu.Lock()
	d.engine = e
	d.mu.Unlock()
	var wakes atomic.Int32
	d.wakeHook = func(e *proxyEngine) error {
		time.Sleep(20 * time.Millisecond) // a pass and a session take a while
		wakes.Add(1)
		e.idle.mu.Lock()
		e.controller, e.idle.sleeping = &proxy.Controller{}, time.Time{}
		e.idle.mu.Unlock()
		return nil
	}
	return d, e, &wakes
}

func idleFor(e *proxyEngine, d time.Duration) {
	e.idle.mu.Lock()
	e.idle.lastUsed = time.Now().Add(-d)
	e.idle.mu.Unlock()
}

// The proxy sleeps only after the idle time without use, and wakes once
// for many connections arriving together.
func TestIdleSleepAndWake(t *testing.T) {
	d, e, wakes := sleepyEngine(t, 15*time.Minute)

	idleFor(e, 10*time.Minute)
	if d.sleepIfIdle(e) {
		t.Fatal("not idle long enough")
	}
	idleFor(e, 16*time.Minute)
	if !d.sleepIfIdle(e) || e.currentController() != nil || e.asleepSince().IsZero() {
		t.Fatal("idle for 16 minutes: asleep")
	}
	if view, _ := d.StatusView(); view.Pass != nil || view.Proxy == nil || view.Proxy.SleepingSince.IsZero() {
		t.Fatal("a sleeping proxy reports no pass and since when it sleeps")
	}

	// Connections arriving together wake it once.
	var wg sync.WaitGroup
	releases := make(chan func(), 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, release, err := d.useController(e, wakeForClient)
			if err != nil || c == nil {
				t.Error(err)
				return
			}
			releases <- release
		}()
	}
	wg.Wait()
	close(releases)
	if wakes.Load() != 1 || !e.asleepSince().IsZero() {
		t.Fatalf("woken %d times", wakes.Load())
	}

	// An open connection keeps it awake however long it lasts.
	idleFor(e, time.Hour)
	if d.sleepIfIdle(e) {
		t.Fatal("asleep while connections are open")
	}
	for release := range releases {
		release()
		release() // releasing twice counts once
	}
	if d.sleepIfIdle(e) {
		t.Fatal("asleep right after the last connection closed")
	}
	idleFor(e, 16*time.Minute)
	if !d.sleepIfIdle(e) {
		t.Fatal("idle again: asleep")
	}
}

func TestIdleSleepOff(t *testing.T) {
	d, e, _ := sleepyEngine(t, 0)
	idleFor(e, 24*time.Hour)
	if d.sleepIfIdle(e) || e.currentController() == nil {
		t.Fatal("idle_sleep 0 never sleeps")
	}
}

func TestIdleSleepSettingChangeRestartsEngine(t *testing.T) {
	d := newTestDaemon(t)
	cfg := d.config()
	cfg.Proxy.IdleSleep = 0
	change, err := d.updateSettings(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !change.restartEngine {
		t.Fatal("changing idle_sleep must restart the engine")
	}
}

func TestIdleSleepOffSkipsMonitor(t *testing.T) {
	d, e, _ := sleepyEngine(t, 0)
	stopped := make(chan struct{})
	done := make(chan struct{})
	go func() {
		d.sleepWhenIdle(e, stopped)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		close(stopped)
		<-done
		t.Fatal("monitor should exit when idle_sleep is disabled")
	}
}

// A tunnel keeps the controller in use until it is closed.
func TestReleasingConnKeepsHalfClose(t *testing.T) {
	released := 0
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		if c, err := tcp.Accept(); err == nil {
			c.Close()
		}
	}()
	raw, err := net.Dial("tcp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := releasingConn(raw, func() { released++ })
	if _, ok := conn.(interface{ CloseWrite() error }); !ok {
		t.Fatal("half-close must be kept")
	}
	_ = conn.Close()
	if released != 1 {
		t.Fatalf("released %d", released)
	}
}

// On a phone (no idle sleep) a session that cannot reconnect on the new
// network is dropped, so the next connection wakes the engine (and WARP)
// instead of failing on the dead one.
func TestFailedReconnectOnNewNetworkDropsTheSession(t *testing.T) {
	d, e, wakes := sleepyEngine(t, 0)
	old := networkSettleSteps
	networkSettleSteps = []time.Duration{0}
	t.Cleanup(func() { networkSettleSteps = old })
	d.reconnectOnNewNetwork(e, e.currentController(), d.networkChanges.Load(), false)
	if e.currentController() != nil {
		t.Fatal("the dead session was kept")
	}
	if _, release, err := d.useController(e, wakeForClient); err != nil || wakes.Load() != 1 {
		t.Fatalf("err=%v wakes=%d", err, wakes.Load())
	} else {
		release()
	}
}

// Automatic kept the last network's WARP (needed a moment ago), and WARP
// does not come up on the new network: the session is dropped and WARP no
// longer counts as needed, so the next connection tries directly instead of
// staying on the dead WARP until the user turns the VPN off.
func TestRecentWarpThatFailsOnTheNewNetworkGoesDirect(t *testing.T) {
	d, e, _ := sleepyEngine(t, 0)
	old := networkSettleSteps
	networkSettleSteps = []time.Duration{0}
	t.Cleanup(func() { networkSettleSteps = old; warpActive.Store(false) })
	warp.SetBinary(filepath.Join(t.TempDir(), "missing")) // WARP cannot start here
	t.Cleanup(func() { warp.SetBinary("") })
	d.cfg.Network.WarpEnabled = true
	d.warpNeededAt.Store(time.Now().UnixNano())
	warpActive.Store(true)
	d.reconnectOnNewNetwork(e, e.currentController(), d.networkChanges.Load(), true)
	if e.currentController() != nil {
		t.Fatal("the session through the dead WARP was kept")
	}
	if warpActive.Load() || d.warpNeededRecently() {
		t.Fatalf("still on WARP: active=%t needed=%t", warpActive.Load(), d.warpNeededRecently())
	}
}

// "Always through WARP" keeps its session when WARP does not come up on the
// new network: it never goes direct, and its own fallback (WARP alone)
// decides at the next connection.
func TestWarpAlwaysKeepsTheSessionWhenWarpFailsOnTheNewNetwork(t *testing.T) {
	d, e, _ := sleepyEngine(t, 0)
	old := networkSettleSteps
	networkSettleSteps = []time.Duration{0}
	t.Cleanup(func() { networkSettleSteps = old; warpActive.Store(false) })
	// An engine that runs but never gets a tunnel: a file that is not a program.
	engine := filepath.Join(t.TempDir(), "aether")
	if err := os.WriteFile(engine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	warp.SetBinary(engine)
	oldWait := warpReadyWait
	warpReadyWait = 300 * time.Millisecond
	t.Cleanup(func() { warp.Default.Stop(); warp.SetBinary(""); warpReadyWait = oldWait })
	d.cfg.Network.WarpEnabled, d.cfg.Network.WarpAlways = true, true
	if err := configureAPIRelay(d.cfg.Network); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = configureAPIRelay(config.Network{}) })
	warpActive.Store(true)
	controller := e.currentController()
	d.reconnectOnNewNetwork(e, controller, d.networkChanges.Load(), true)
	if e.currentController() != controller || !warpActive.Load() {
		t.Fatalf("warp_always went direct: kept=%t active=%t", e.currentController() == controller, warpActive.Load())
	}
}
