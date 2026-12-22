package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/fxa"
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

// The defaults read as Auto on HTTP/2. Every way, and every switch the
// box shows for it turned on and off, makes valid settings that read back
// as that way, from the defaults and from every other way, and withRoute
// puts the same route back. HTTP/2, the default transport, stays on.
func TestRoutesReadBack(t *testing.T) {
	withWarp(t)
	if got := routeOf(config.Default()); got != "auto+h2" {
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
					want := on || o.id == optionH2
					if o.on(next) != want || methodOf(next) != m.id {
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

// The panel's ways in their order, each one's box, and the settings each
// switch stands for (Settings: Protocol, Sni spoofing, WARP path, Use
// WireGuard for WARP, Foreign WARP exit).
func TestPanelLayout(t *testing.T) {
	withWarp(t)
	want := map[string]string{
		methodAuto:     "h1 h2 h3",
		methodMozilla:  "warp-chain warp-chain-wg",
		methodWarpOnly: "warp-via-mozilla gool",
		methodWGOnly:   "",
	}
	ways, _ := methodChoices(config.Default())
	var ids []string
	for _, w := range ways {
		ids = append(ids, w.ID)
		cfg, _ := withMethod(config.Default(), w.ID)
		var shown []string
		for _, o := range shownOptions(cfg) {
			if o.id != optionSNI { // only where the decoy is available
				shown = append(shown, o.id)
			}
		}
		if got := strings.Join(shown, " "); got != want[w.ID] {
			t.Errorf("%s box %q, want %q", w.ID, got, want[w.ID])
		}
	}
	if got := strings.Join(ids, " "); got != "auto mozilla warp-only wg-only" {
		t.Fatalf("ways %q", got)
	}
	cfg, _ := withRoute(config.Default(), "mozilla+warp-chain")
	if n := cfg.Network; !n.WarpEnabled || !n.WarpAlways || n.WarpOnly || n.WarpPath != config.WarpPathDirect || n.WarpProtocol != "" {
		t.Fatalf("Mozilla through WARP: %+v", n)
	}
	cfg, _ = withRoute(cfg, "mozilla+warp-chain-wg")
	if n := cfg.Network; !n.WarpAlways || n.WarpPath != config.WarpPathDirect || n.WarpProtocol != config.WarpProtocolWG {
		t.Fatalf("Mozilla through WireGuard: %+v", n)
	}
	cfg, _ = withRoute(cfg, "warp-only+warp-via-mozilla")
	if n := cfg.Network; n.WarpOnly || !n.WarpEnabled || !n.WarpAlways || n.WarpPath != config.WarpPathMozilla || n.WarpProtocol != "" {
		t.Fatalf("WARP through Mozilla: %+v", n)
	}
	cfg, _ = withRoute(config.Default(), "auto+h1")
	if cfg.Proxy.Transport != "h1" || methodOf(cfg) != methodAuto {
		t.Fatalf("HTTP/1.1: %s %s", cfg.Proxy.Transport, methodOf(cfg))
	}
}

// A switch turns off the ones it does not go with, and leaving a way
// leaves it whole: Mozilla after WARP through Mozilla is Mozilla alone.
func TestRouteOptionsExcludeEachOther(t *testing.T) {
	withWarp(t)
	cfg := config.Default()
	cfg, _ = withOption(cfg, optionH3, true)
	cfg, _ = withOption(cfg, optionH1, true)
	if cfg.Proxy.Transport != "h1" || routeOf(cfg) != "auto+h1" {
		t.Fatalf("h1 after h3: %s %q", cfg.Proxy.Transport, routeOf(cfg))
	}
	cfg, _ = withOption(cfg, optionH1, false)
	if cfg.Proxy.Transport != "h2" {
		t.Fatalf("HTTP/1.1 off: %s", cfg.Proxy.Transport)
	}
	cfg.Network.SNISpoof = true
	cfg, _ = withOption(cfg, optionH3, true)
	if cfg.Network.SNISpoof || cfg.Proxy.Transport != "h3" {
		t.Fatalf("h3 left the decoy on")
	}
	cfg, _ = withMethod(cfg, methodMozilla)
	if cfg.Network.WarpEnabled || routeOf(cfg) != methodMozilla {
		t.Fatalf("Mozilla direct: %q", routeOf(cfg))
	}
	cfg, _ = withOption(cfg, optionWarpChain, true)
	cfg, _ = withOption(cfg, optionWarpChainWG, true)
	if routeOf(cfg) != "mozilla+warp-chain-wg" {
		t.Fatalf("WireGuard chain after MASQUE chain: %q", routeOf(cfg))
	}
	cfg, _ = withMethod(cfg, methodWarpOnly)
	cfg, _ = withOption(cfg, optionGool, true)
	cfg, _ = withOption(cfg, optionWarpViaMozilla, true)
	if routeOf(cfg) != "warp-only+warp-via-mozilla+gool" || cfg.Validate() != nil {
		t.Fatalf("WARP through Mozilla with gool: %q %v", routeOf(cfg), cfg.Validate())
	}
	cfg, _ = withMethod(cfg, methodMozilla)
	if n := cfg.Network; n.WarpEnabled || n.WarpAlways || routeOf(cfg) != methodMozilla {
		t.Fatalf("Mozilla after WARP through Mozilla: %q", routeOf(cfg))
	}
	cfg, _ = withMethod(cfg, methodWGOnly)
	if n := cfg.Network; !n.WarpOnly || n.WarpGool || n.WarpProtocol != config.WarpProtocolWG {
		t.Fatalf("wg-only: %+v", n)
	}
	cfg, _ = withMethod(cfg, methodAuto) // its transport kept from before
	if routeOf(cfg) != "auto+h3" {
		t.Fatalf("back on Auto: %q", routeOf(cfg))
	}
}

// What withRoute does not take: a name that is none, an older build's
// switch, a switch for another way, and, without the engine, any WARP
// switch.
func TestWithRouteRefuses(t *testing.T) {
	withWarp(t)
	for _, route := range []string{"", "tor", "h2", "warp-wg", "warp-only+h3", "mozilla+wg", "mozilla+warp-fallback", "auto+warp-chain", "mozilla+h3", "wg-only+gool", "auto+h2+h2"} {
		if _, ok := withRoute(config.Default(), route); ok {
			t.Errorf("%q taken", route)
		}
	}
	warp.SetBinary(filepath.Join(t.TempDir(), "none"))
	if _, ok := withRoute(config.Default(), "mozilla+warp-chain"); ok {
		t.Fatal("WARP taken without the engine")
	}
	ways, options := methodChoices(config.Default())
	if len(ways) != 2 || ways[0].ID != methodAuto || !ways[0].On || ways[1].ID != methodMozilla || ways[0].Alone {
		t.Fatalf("ways without the engine: %+v", ways)
	}
	for _, o := range options {
		if o, _ := findOption(o.ID); o.warp {
			t.Fatalf("a WARP switch without the engine: %+v", options)
		}
	}
}

// While an upstream proxy is in use, the WARP switches show as idle.
func TestMethodChoicesIdleBehindUpstreamProxy(t *testing.T) {
	withWarp(t)
	cfg, _ := withRoute(config.Default(), "mozilla+warp-chain")
	cfg.Network.UpstreamProxyEnabled, cfg.Network.UpstreamProxy = true, "127.0.0.1:1080"
	_, options := methodChoices(cfg)
	if len(options) != 2 || !options[0].On || !options[0].Idle {
		t.Fatalf("chain not idle: %+v", options)
	}
	cfg, _ = withMethod(cfg, methodAuto)
	if _, options = methodChoices(cfg); options[0].Idle {
		t.Fatal("HTTP/1.1 idle behind the proxy")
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
	if cfg := d.config(); cfg.Proxy.Transport != "h3" || routeOf(cfg) != "auto+h3" {
		t.Fatalf("saved transport=%s route=%q", cfg.Proxy.Transport, routeOf(cfg))
	}
	view, err := d.StatusView()
	if err != nil || view.Method != methodAuto || view.Route != "auto+h3" || len(view.Methods) == 0 {
		t.Fatalf("status method %q route %q ways %+v err=%v", view.Method, view.Route, view.Methods, err)
	}
	if code := post(`{"method":"mozilla"}`); code != http.StatusOK || d.config().Proxy.Transport != "h3" || routeOf(d.config()) != methodMozilla {
		t.Fatalf("the way alone answered %d and changed its switches", code)
	}
	if code := post(`{"method":"auto"}`); code != http.StatusOK || routeOf(d.config()) != "auto+h3" {
		t.Fatalf("Auto in one call: %d %q", code, routeOf(d.config()))
	}
	for body, want := range map[string]int{
		`{"method":"tor"}`:                   http.StatusBadRequest,
		`{"method":"h3"}`:                    http.StatusBadRequest,
		`{"option":"warp-chain","on":true}`:  http.StatusBadRequest, // not shown: no WARP here
		`{"method":"mozilla","option":"h3"}`: http.StatusBadRequest,
		`{"method":"warp-only"}`:             http.StatusConflict, // no engine in this build
	} {
		if code := post(body); code != want {
			t.Errorf("%s answered %d, want %d", body, code, want)
		}
	}
	if routeOf(d.config()) != "auto+h3" {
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

// Two settings changes at once: each reads the settings, changes one thing
// and saves them again. A mode pick and a location are not related, so both
// must land. Without one settings lock around the whole read-change-save,
// the later save writes the read of the earlier change back out.
func TestSettingsChangesAtOnceKeepBoth(t *testing.T) {
	withWarp(t)
	d := newTestDaemon(t)
	s := &dashboardServer{d: d}
	for round := 1; round <= 25; round++ {
		// Every round starts from the same settings.
		if _, err := d.changeSettings(func(cfg *config.Config) error {
			*cfg = config.Default()
			return nil
		}, nil); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			s.handleMethod(rec, httptest.NewRequest(http.MethodPost, "/api/method", strings.NewReader(`{"method":"wg-only"}`)))
			if rec.Code != http.StatusOK {
				t.Errorf("round %d: the way answered %d", round, rec.Code)
			}
		}()
		go func() {
			defer wg.Done()
			if err := d.SetLocation("de"); err != nil {
				t.Errorf("round %d: setting the location failed: %v", round, err)
			}
		}()
		wg.Wait()
		if cfg := d.config(); methodOf(cfg) != methodWGOnly || cfg.Proxy.Country != "de" {
			t.Fatalf("round %d: in memory method=%q country=%q, want both changes", round, methodOf(cfg), cfg.Proxy.Country)
		}
		saved, _, err := config.Load(d.paths.Config)
		if err != nil {
			t.Fatal(err)
		}
		if methodOf(saved) != methodWGOnly || saved.Proxy.Country != "de" {
			t.Fatalf("round %d: saved method=%q country=%q, want both changes", round, methodOf(saved), saved.Proxy.Country)
		}
	}
}

// A settings write waits for the one before it instead of running on the
// settings the other is still changing.
func TestSettingsWriteWaitsForAnother(t *testing.T) {
	d := newTestDaemon(t)
	d.settingsMu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := d.changeSettings(func(cfg *config.Config) error {
			cfg.Proxy.Country = "de"
			return nil
		}, nil)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("a settings change ran while another held the settings lock: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	d.settingsMu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the settings change failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a settings change did not run after the settings lock was released")
	}
	if got := d.config().Proxy.Country; got != "de" {
		t.Fatalf("the location saved as %q", got)
	}
}

// An account change saves the settings with the account order in them. It is
// one settings write with the change that made it, so a settings change at
// once with it must not be written over by the older copy the account save
// read before the change.
func TestAccountSaveKeepsASettingsChange(t *testing.T) {
	d := newTestDaemon(t)
	for round := 1; round <= 25; round++ {
		if _, err := d.changeSettings(func(cfg *config.Config) error {
			*cfg = config.Default()
			return nil
		}, nil); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := d.SetLocation("de"); err != nil {
				t.Errorf("round %d: setting the location failed: %v", round, err)
			}
		}()
		go func() {
			defer wg.Done()
			name := fmt.Sprintf("race-%d@example.com", round)
			if _, _, err := d.store.Add(name, &fxa.SavedTokens{AccessToken: "access", RefreshToken: "refresh", ObtainedAt: time.Now(), ExpiresIn: 3600}, time.Now()); err != nil {
				t.Errorf("round %d: adding an account failed: %v", round, err)
				return
			}
			if err := d.accountsChanged(); err != nil {
				t.Errorf("round %d: the account change failed: %v", round, err)
			}
		}()
		wg.Wait()
		saved, _, err := config.Load(d.paths.Config)
		if err != nil {
			t.Fatal(err)
		}
		if saved.Proxy.Country != "de" {
			t.Fatalf("round %d: the account save wrote the location as %q", round, saved.Proxy.Country)
		}
	}
}

// An account edit and its save are one settings write: another settings
// change landing at the same time waits for it instead of running on the
// settings the edit is changing, so neither is lost. Here the other change
// holds the settings lock: the edit must not be made yet, and must land once
// the lock is free, on disk as well.
func TestAccountEditWaitsForASettingsChange(t *testing.T) {
	d := newTestDaemon(t)
	id := addTestAccount(t, d, "Main")
	addTestAccount(t, d, "Other")
	enabled := func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, ref := range d.cfg.Accounts.Order {
			if ref.ID == id {
				return ref.Enabled
			}
		}
		t.Fatalf("the test account is not in the order")
		return false
	}
	if !enabled() {
		t.Fatal("the test account starts turned off")
	}

	d.settingsMu.Lock()
	done := make(chan error, 1)
	go func() { done <- d.setAccountEnabled(id, false) }()
	select {
	case err := <-done:
		t.Fatalf("an account edit ran while another settings change held the settings lock: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if !enabled() {
		t.Fatal("an account edit changed the settings while another settings change held the settings lock")
	}
	d.settingsMu.Unlock()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the account edit failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the account edit did not run after the settings lock was released")
	}
	if enabled() {
		t.Fatal("the account edit did not land")
	}
	saved, _, err := config.Load(d.paths.Config)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range saved.Accounts.Order {
		if ref.ID == id && ref.Enabled {
			t.Fatalf("the saved settings still have the test account turned on")
		}
	}
}

// SetLocation decides what this call changed on the settings it is applied
// to, not on a copy read before them: a location another change set in the
// meantime is the location it asked for, so the given-up connect's note is
// about the location before and stays.
func TestSetLocationDecidesOnTheSettingsItSaves(t *testing.T) {
	d := newTestDaemon(t)
	addTestAccount(t, d, "Main")
	d.mu.Lock()
	d.connectFailure = "exit_unreachable"
	d.mu.Unlock()

	// Another settings change is in flight, holding the settings lock, and
	// the same location is set while this call waits for it.
	d.settingsMu.Lock()
	done := make(chan error, 1)
	go func() { done <- d.SetLocation("de") }()
	time.Sleep(50 * time.Millisecond) // the call read the settings by now
	d.mu.Lock()
	d.cfg.Proxy.Country = "de"
	d.mu.Unlock()
	if err := config.Save(d.paths.Config, d.config()); err != nil {
		t.Fatal(err)
	}
	d.settingsMu.Unlock()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("setting the location failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("setting the location did not run after the settings lock was released")
	}
	d.mu.Lock()
	note := d.connectFailure
	d.mu.Unlock()
	if note != "exit_unreachable" {
		t.Fatalf("the note of a location that did not change became %q", note)
	}

	// The location this call does change clears the note.
	d.mu.Lock()
	d.connectFailure = "exit_unreachable"
	d.mu.Unlock()
	if err := d.SetLocation("nl"); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	note = d.connectFailure
	d.mu.Unlock()
	if note != "" {
		t.Fatalf("the note of the location before this change was kept: %q", note)
	}
}

// A full settings save made on settings read before a method pick is
// refused, so the pick stays; the page reads them again. A save without a
// revision (an older app) is taken as before.
func TestStaleSettingsSaveIsRefused(t *testing.T) {
	d := newTestDaemon(t)
	s := &dashboardServer{d: d}
	call := func(method string, handle http.HandlerFunc, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		handle(rec, httptest.NewRequest(method, "/api/x", strings.NewReader(body)))
		return rec
	}
	read := func() settingsView {
		var view settingsView
		if err := json.Unmarshal(call(http.MethodGet, s.handleSettingsGet, "").Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		return view
	}
	put := func(view settingsView, rev *uint64) int {
		body, _ := json.Marshal(map[string]any{"config": view.Config, "revision": rev})
		return call(http.MethodPut, s.handleSettingsPut, string(body)).Code
	}
	page := read()
	if rec := call(http.MethodPost, s.handleMethod, `{"option":"h3","on":true}`); rec.Code != http.StatusOK {
		t.Fatalf("the pick answered %d", rec.Code)
	}
	if code := put(page, &page.Revision); code != http.StatusConflict {
		t.Fatalf("a save on settings read before the pick answered %d, want 409", code)
	}
	if got := d.config().Proxy.Transport; got != "h3" {
		t.Fatalf("the stale save put the transport back to %q", got)
	}
	fresh := read()
	if fresh.Revision == page.Revision || fresh.Config.Proxy.Transport != "h3" {
		t.Fatalf("read again: revision %d (was %d), transport %q", fresh.Revision, page.Revision, fresh.Config.Proxy.Transport)
	}
	fresh.Config.Proxy.Country = "de"
	if code := put(fresh, &fresh.Revision); code != http.StatusOK || d.config().Proxy.Country != "de" || d.config().Proxy.Transport != "h3" {
		t.Fatalf("a save on fresh settings answered %d", code)
	}
	if code := put(read(), nil); code != http.StatusOK {
		t.Fatalf("a save without a revision answered %d", code)
	}
}

// A settings write whose save fails changes nothing in memory either: the
// running settings stay the ones on disk.
func TestFailedSettingsSaveChangesNothing(t *testing.T) {
	d := newTestDaemon(t)
	id := addTestAccount(t, d, "Main")
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	d.paths.Config = filepath.Join(blocker, "config.json") // under a file: no save
	if err := d.setAccountEnabled(id, false); err == nil {
		t.Fatal("the save did not fail")
	}
	if order := d.config().Accounts.Order; len(order) != 1 || !order[0].Enabled {
		t.Fatalf("a failed save changed the settings in memory: %+v", order)
	}
	if _, _, err := d.store.Add("new@example.com", &fxa.SavedTokens{AccessToken: "a", RefreshToken: "r", ObtainedAt: time.Now(), ExpiresIn: 3600}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := d.accountsChanged(); err == nil {
		t.Fatal("the account order save did not fail")
	}
	if order := d.config().Accounts.Order; len(order) != 1 {
		t.Fatalf("a failed account save changed the order in memory: %+v", order)
	}
}

// WARP alone standing in for "always through WARP" or Automatic
// (warpOnlyFallback) ends when another way is saved: Mozilla through WARP,
// picked in the panel, must not run on WARP alone.
func TestPickedWayEndsWarpAloneStandIn(t *testing.T) {
	withWarp(t)
	d := newTestDaemon(t)
	s := &dashboardServer{d: d}
	warpOnlyFallback.Store(true)
	t.Cleanup(func() { warpOnlyFallback.Store(false) })
	for _, body := range []string{`{"method":"mozilla"}`, `{"option":"warp-chain","on":true}`} {
		rec := httptest.NewRecorder()
		s.handleMethod(rec, httptest.NewRequest(http.MethodPost, "/api/method", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s answered %d", body, rec.Code)
		}
	}
	if n := d.config().Network; routeOf(d.config()) != "mozilla+warp-chain" || warpOnly(n) {
		t.Fatalf("route %q runs on WARP alone=%v", routeOf(d.config()), warpOnly(n))
	}
}

// "WARP through Mozilla" turned off, or the WARP way picked after it, is WARP
// alone: the engine through Mozilla does not stay up beside it (warp_always
// is kept from before, so "always" alone did not end it).
func TestWarpAloneEndsWarpThroughMozilla(t *testing.T) {
	withWarp(t)
	via, ok := withRoute(config.Default(), "warp-only+warp-via-mozilla")
	if !ok {
		t.Fatal("no WARP through Mozilla route")
	}
	alone, ok := withOption(via, optionWarpViaMozilla, false)
	if !ok || routeOf(alone) != methodWarpOnly || !alone.Network.WarpAlways {
		t.Fatalf("turned off: route %q warp_always=%t", routeOf(alone), alone.Network.WarpAlways)
	}
	warpBeside.Store(true)
	t.Cleanup(func() { warpBeside.Store(false) })
	if err := configureAPIRelay(alone.Network); err != nil {
		t.Fatal(err)
	}
	if warpBeside.Load() {
		t.Fatal("WARP through Mozilla stayed on beside WARP alone")
	}
}
