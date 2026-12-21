package service

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/netstate"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// withWarp makes the WARP engine part of this build for the test: the
// test binary stands in for it, and is never run by these tests.
func withWarp(t *testing.T) {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	warp.SetBinary(bin)
	t.Cleanup(func() { warp.SetBinary("") })
}

// The defaults read as Mozilla with WARP when it does not answer. Every
// way, and every switch the box shows for it turned on, makes valid
// settings that read back as that route, from the defaults and from every
// other way, and withRoute puts the same route back.
func TestRoutesReadBack(t *testing.T) {
	withWarp(t)
	if got := routeOf(config.Default()); got != methodMozilla+"+"+optionWarpFallback {
		t.Fatalf("defaults read as %q", got)
	}
	for _, from := range methods {
		base, _ := withMethod(config.Default(), from.id)
		for _, m := range methods {
			cfg, ok := withMethod(base, m.id)
			if !ok || methodOf(cfg) != m.id {
				t.Fatalf("%s from %s reads as %q", m.id, from.id, methodOf(cfg))
			}
			for _, o := range shownOptions(cfg) {
				for _, on := range []bool{true, false} {
					next, ok := withOption(cfg, o.id, on)
					if !ok {
						t.Fatalf("%s: %s refused", m.id, o.id)
					}
					if err := next.Validate(); err != nil {
						t.Fatalf("%s %s=%t from %s: %v", m.id, o.id, on, from.id, err)
					}
					if o.on(next) != on || methodOf(next) != m.id {
						t.Fatalf("%s %s=%t reads %t on %q", m.id, o.id, on, o.on(next), methodOf(next))
					}
					route := routeOf(next)
					again, ok := withRoute(config.Default(), route)
					if !ok || routeOf(again) != route {
						t.Fatalf("route %q put back as %q (ok=%t)", route, routeOf(again), ok)
					}
				}
			}
		}
	}
	if _, ok := withMethod(config.Default(), "tor"); ok {
		t.Fatal("an unknown method was taken")
	}
	// The ways that leave Mozilla out say so: the app asks before them.
	ways, _ := methodChoices(config.Default())
	for _, w := range ways {
		if alone, _ := withMethod(config.Default(), w.ID); w.Alone != alone.Network.WarpOnly {
			t.Errorf("%s alone=%t", w.ID, w.Alone)
		}
	}
}

// A switch turns off the ones it does not go with: WARP from the start
// leaves no fallback, HTTP/3 or decoy; WireGuard and gool exclude each
// other; HTTP/3 off leaves HTTP/1.1 as it is.
func TestRouteOptionsExcludeEachOther(t *testing.T) {
	withWarp(t)
	cfg := config.Default()
	cfg, _ = withOption(cfg, optionH3, true)
	cfg, _ = withOption(cfg, optionWarpChain, true)
	if n := cfg.Network; !n.WarpAlways || !n.WarpEnabled || n.WarpPath != config.WarpPathDirect || cfg.Proxy.Transport != "h2" {
		t.Fatalf("chain: %+v transport=%s", n, cfg.Proxy.Transport)
	}
	if got := routeOf(cfg); got != "mozilla+warp-chain" {
		t.Fatalf("route %q", got)
	}
	cfg, _ = withOption(cfg, optionGool, true)
	cfg, _ = withOption(cfg, optionWG, true)
	if n := cfg.Network; n.WarpGool || n.WarpProtocol != config.WarpProtocolWG {
		t.Fatalf("wg after gool: gool=%t protocol=%q", n.WarpGool, n.WarpProtocol)
	}
	cfg, _ = withOption(cfg, optionWarpFallback, true)
	if n := cfg.Network; n.WarpAlways || !n.WarpEnabled || routeOf(cfg) != "mozilla+warp-fallback+wg" {
		t.Fatalf("fallback: always=%t route=%q", n.WarpAlways, routeOf(cfg))
	}
	cfg, _ = withOption(cfg, optionWarpFallback, false)
	if cfg.Network.WarpEnabled || routeOf(cfg) != "mozilla" {
		t.Fatalf("WARP off: route %q", routeOf(cfg))
	}
	cfg.Proxy.Transport = "h1"
	if cfg, _ = withOption(cfg, optionH3, false); cfg.Proxy.Transport != "h1" {
		t.Fatalf("HTTP/3 off changed HTTP/1.1 to %s", cfg.Proxy.Transport)
	}
	// The ways alone: WireGuard turns gool off, and Mozilla keeps what
	// its switches were.
	cfg, _ = withRoute(config.Default(), "mozilla+warp-chain+gool")
	cfg, _ = withMethod(cfg, methodWGOnly)
	if n := cfg.Network; !n.WarpOnly || n.WarpGool || n.WarpProtocol != config.WarpProtocolWG || routeOf(cfg) != methodWGOnly {
		t.Fatalf("wg-only: %+v route %q", n, routeOf(cfg))
	}
	cfg, _ = withMethod(cfg, methodMozilla)
	if got := routeOf(cfg); got != "mozilla+warp-chain+wg" {
		t.Fatalf("back on Mozilla: %q", got)
	}
}

// What withRoute does not take: a name that is none, an older build's
// method, a switch for another way, one whose condition is not met, and,
// without the engine, any WARP switch.
func TestWithRouteRefuses(t *testing.T) {
	withWarp(t)
	for _, route := range []string{"", "tor", "auto", "warp-wg", "warp-only+h3", "mozilla+wg", "mozilla+warp-chain+h3", "mozilla+warp-fallback+warp-fallback"} {
		if _, ok := withRoute(config.Default(), route); ok {
			t.Errorf("%q taken", route)
		}
	}
	warp.SetBinary(filepath.Join(t.TempDir(), "none"))
	if _, ok := withRoute(config.Default(), "mozilla+warp-chain"); ok {
		t.Fatal("WARP taken without the engine")
	}
	ways, options := methodChoices(config.Default())
	if len(ways) != 1 || ways[0].ID != methodMozilla || !ways[0].On || ways[0].Alone {
		t.Fatalf("ways without the engine: %+v", ways)
	}
	for _, o := range options {
		if o.ID == optionWarpChain || o.ID == optionWarpFallback {
			t.Fatalf("a WARP switch without the engine: %+v", options)
		}
	}
}

// While an upstream proxy is in use, the WARP switches show as idle.
func TestMethodChoicesIdleBehindUpstreamProxy(t *testing.T) {
	withWarp(t)
	cfg := config.Default()
	cfg.Network.UpstreamProxyEnabled, cfg.Network.UpstreamProxy = true, "127.0.0.1:1080"
	_, options := methodChoices(cfg)
	seen := false
	for _, o := range options {
		if o.ID == optionWarpFallback {
			seen = o.On && o.Idle
		}
		if o.ID == optionH3 && o.Idle {
			t.Fatal("HTTP/3 idle behind the proxy")
		}
	}
	if !seen {
		t.Fatalf("fallback not idle: %+v", options)
	}
}

// The method that connected is kept by network, read back at once and
// after a restart, and the oldest networks go past the limit.
func TestMethodMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), methodsFileName)
	noteMethod(path, "cellular:43235", "wg-only")
	noteMethod(path, "wifi", "mozilla+h3")
	noteMethod(path, "", "mozilla")  // no network: nothing kept
	noteMethod(path, "ethernet", "") // no method: nothing kept
	methodMemory.mu.Lock()
	methodMemory.seen = nil // as a new start of the core reads it
	methodMemory.mu.Unlock()
	if got := workedMethod(path, "cellular:43235"); got != "wg-only" {
		t.Fatalf("cellular: %q", got)
	}
	if got := workedMethod(path, "wifi"); got != "mozilla+h3" {
		t.Fatalf("wifi: %q", got)
	}
	if workedMethod(path, "") != "" || workedMethod(path, "ethernet") != "" {
		t.Fatal("a network never seen has a method")
	}
	for i := range maxMethodNetworks {
		noteMethod(path, "net-"+string(rune('a'+i)), "mozilla")
	}
	if workedMethod(path, "cellular:43235") != "" {
		t.Fatal("the oldest network was kept past the limit")
	}
}

// The phone's name for the network comes first; a report forgets it.
func TestMethodNetworkIsThePhonesName(t *testing.T) {
	t.Cleanup(func() { netstate.SetIdentity("") })
	netstate.SetIdentity("cellular:43235")
	if got := methodNetwork(); got != "cellular:43235" {
		t.Fatalf("network %q", got)
	}
	netstate.Report(true)
	if netstate.Identity() != "" {
		t.Fatal("a network report kept the old network's name")
	}
}

// POST /api/method sets a way, a switch, or a whole route, and refuses a
// name that is none, a switch the box does not show, and WARP without the
// engine; the status shows what was set.
func TestHandleMethod(t *testing.T) {
	d := newTestDaemon(t)
	s := &dashboardServer{d: d}
	post := func(body string) int {
		rec := httptest.NewRecorder()
		s.handleMethod(rec, httptest.NewRequest(http.MethodPost, "/api/method", strings.NewReader(body)))
		return rec.Code
	}
	if code := post(`{"option":"h3","on":true}`); code != http.StatusOK {
		t.Fatalf("h3 answered %d", code)
	}
	if cfg := d.config(); cfg.Proxy.Transport != "h3" || routeOf(cfg) != "mozilla+h3" {
		t.Fatalf("saved transport=%s route=%q", cfg.Proxy.Transport, routeOf(cfg))
	}
	view, err := d.StatusView()
	if err != nil || view.Method != methodMozilla || view.Route != "mozilla+h3" || len(view.Methods) == 0 {
		t.Fatalf("status method %q route %q ways %+v err=%v", view.Method, view.Route, view.Methods, err)
	}
	if code := post(`{"method":"mozilla"}`); code != http.StatusOK || d.config().Proxy.Transport != "h3" {
		t.Fatalf("the way alone answered %d and changed its switches", code)
	}
	for body, want := range map[string]int{
		`{"method":"tor"}`:                   http.StatusBadRequest,
		`{"method":"h3"}`:                    http.StatusBadRequest,
		`{"option":"wg","on":true}`:          http.StatusBadRequest, // not shown: no WARP here
		`{"method":"mozilla","option":"h3"}`: http.StatusBadRequest,
		`{"method":"warp-only"}`:             http.StatusConflict, // no engine in this build
	} {
		if code := post(body); code != want {
			t.Errorf("%s answered %d, want %d", body, code, want)
		}
	}
	if code := post(`{"method":"mozilla"}`); code != http.StatusOK || routeOf(d.config()) != "mozilla+h3" {
		t.Fatalf("refusals changed the route to %q", routeOf(d.config()))
	}
}

// A passing test keeps, for the network, the route the engine runs on, not
// one the settings moved to before the engine restarted on it: that one
// has not connected yet. A test of an engine no longer running keeps none.
func TestPassingTestRemembersTheEnginesRoute(t *testing.T) {
	d := newTestDaemon(t)
	netstate.SetIdentity("wifi:route-test")
	t.Cleanup(func() { netstate.SetIdentity("") })
	running := config.Default()
	engine := &proxyEngine{cfg: running}
	d.mu.Lock()
	d.engine = engine
	d.cfg.Proxy.Transport = "h3" // saved; the restart has not come yet
	d.mu.Unlock()
	if routeOf(d.config()) == routeOf(running) {
		t.Fatal("the settings did not move to another route")
	}
	d.keepTest(engine, proxy.ConnectionTestResult{OK: true})
	if got := workedMethod(d.paths.Methods, "wifi:route-test"); got != routeOf(running) {
		t.Fatalf("remembered %q, want the engine's %q", got, routeOf(running))
	}
	old := &proxyEngine{cfg: d.config()}
	d.keepTest(old, proxy.ConnectionTestResult{OK: true})
	if got := workedMethod(d.paths.Methods, "wifi:route-test"); got != routeOf(running) {
		t.Fatalf("an old engine's test kept %q", got)
	}
}
