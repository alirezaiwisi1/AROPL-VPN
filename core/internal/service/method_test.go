package service

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/netstate"
)

// Each method sets valid settings that read back as that method, from the
// defaults and from another method; the defaults are Automatic, and HTTP/1.1
// is none of them.
func TestMethodsReadBack(t *testing.T) {
	if got := methodOf(config.Default()); got != methodAuto {
		t.Fatalf("defaults read as %q", got)
	}
	for _, from := range methods {
		base, _ := withMethod(config.Default(), from)
		for _, m := range methods {
			cfg, ok := withMethod(base, m)
			if !ok {
				t.Fatalf("%s refused", m)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("%s from %s: %v", m, from, err)
			}
			if got := methodOf(cfg); got != m {
				t.Errorf("%s from %s reads as %q", m, from, got)
			}
		}
	}
	cfg := config.Default()
	cfg.Proxy.Transport = "h1"
	if got := methodOf(cfg); got != "" {
		t.Fatalf("HTTP/1.1 reads as %q", got)
	}
	if _, ok := withMethod(cfg, "tor"); ok {
		t.Fatal("an unknown method was taken")
	}
}

// WireGuard after gool turns gool off (they do not go together), WARP alone
// stays as the user set it, and a Mozilla method leaves WARP alone off.
func TestMethodSwitchingKeepsSettingsApart(t *testing.T) {
	cfg := config.Default()
	cfg, _ = withMethod(cfg, methodWarpGool)
	cfg, _ = withMethod(cfg, methodWarpWG)
	if n := cfg.Network; n.WarpGool || n.WarpProtocol != config.WarpProtocolWG || warpProtocol(n) != "wg" {
		t.Fatalf("gool=%t protocol=%q", n.WarpGool, n.WarpProtocol)
	}
	cfg.Network.WarpOnly = true
	cfg, _ = withMethod(cfg, methodWarpMasque)
	if !cfg.Network.WarpOnly || cfg.Network.WarpProtocol != "" {
		t.Fatalf("only=%t protocol=%q", cfg.Network.WarpOnly, cfg.Network.WarpProtocol)
	}
	cfg, _ = withMethod(cfg, methodSNI)
	if n := cfg.Network; n.WarpOnly || n.WarpAlways || n.WarpEnabled || !n.SNISpoof || cfg.Proxy.Transport != "h2" {
		t.Fatalf("sni: %+v transport=%s", n, cfg.Proxy.Transport)
	}
}

// The method that connected is kept by network, read back at once and
// after a restart, and the oldest networks go past the limit.
func TestMethodMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), methodsFileName)
	noteMethod(path, "cellular:43235", methodWarpWG)
	noteMethod(path, "wifi", methodH2)
	noteMethod(path, "", methodH3)   // no network: nothing kept
	noteMethod(path, "ethernet", "") // no method: nothing kept
	methodMemory.mu.Lock()
	methodMemory.seen = nil // as a new start of the core reads it
	methodMemory.mu.Unlock()
	if got := workedMethod(path, "cellular:43235"); got != methodWarpWG {
		t.Fatalf("cellular: %q", got)
	}
	if got := workedMethod(path, "wifi"); got != methodH2 {
		t.Fatalf("wifi: %q", got)
	}
	if workedMethod(path, "") != "" || workedMethod(path, "ethernet") != "" {
		t.Fatal("a network never seen has a method")
	}
	for i := range maxMethodNetworks {
		noteMethod(path, "net-"+string(rune('a'+i)), methodAuto)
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

// POST /api/method saves the method's settings, and refuses a name that is
// none.
func TestHandleMethod(t *testing.T) {
	d := newTestDaemon(t)
	s := &dashboardServer{d: d}
	rec := httptest.NewRecorder()
	s.handleMethod(rec, httptest.NewRequest(http.MethodPost, "/api/method", strings.NewReader(`{"method":"h3"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("answer %d %s", rec.Code, rec.Body.String())
	}
	if cfg := d.config(); cfg.Proxy.Transport != "h3" || cfg.Network.WarpEnabled || methodOf(cfg) != methodH3 {
		t.Fatalf("saved transport=%s warp=%t", cfg.Proxy.Transport, cfg.Network.WarpEnabled)
	}
	view, err := d.StatusView()
	if err != nil || view.Method != methodH3 {
		t.Fatalf("status method %q err=%v", view.Method, err)
	}
	rec = httptest.NewRecorder()
	s.handleMethod(rec, httptest.NewRequest(http.MethodPost, "/api/method", strings.NewReader(`{"method":"tor"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown method answered %d", rec.Code)
	}
}
