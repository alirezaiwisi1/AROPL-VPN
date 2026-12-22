package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// The real engine's tests (warp/real_test.go has the engine alone):
// ARMAN_VPN_REAL_WARP is Aether's path. Skipped without it, or when WARP's
// API does not answer.
const realWarpEngine = "ARMAN_VPN_REAL_WARP"

func realWarpDaemon(t *testing.T) *Daemon {
	t.Helper()
	bin := os.Getenv(realWarpEngine)
	if bin == "" {
		t.Skip(realWarpEngine + " is not set: the real WARP engine's tests do not run")
	}
	if c, err := net.DialTimeout("tcp", "api.cloudflareclient.com:443", 5*time.Second); err != nil {
		t.Skipf("no way to WARP's API here: %v", err)
	} else {
		c.Close()
	}
	t.Setenv(fakeWarp, "")
	warp.SetBinary(bin)
	d := newTestDaemon(t)
	oldWait := warpReadyWait
	warpReadyWait = 3 * time.Minute
	t.Cleanup(func() {
		warpReadyWait = oldWait
		warp.Default.Stop()
		warp.Via.Stop()
		warp.Probe.Stop()
		warp.SetBinary("")
		warpActive.Store(false)
		warpOnlyFallback.Store(false)
		_ = configureAPIRelay(config.Default().Network)
		warp.SetProtocol(warp.ProtocolMasque)
	})
	return d
}

// pickRoute puts the panel on a method, with options turned on.
func pickRoute(t *testing.T, d *Daemon, method string, options ...string) {
	t.Helper()
	if _, err := d.changeSettings(func(c *config.Config) error {
		m, _ := findMethod(method)
		m.set(c)
		for _, id := range options {
			o, _ := findOption(id)
			o.set(c, true)
		}
		return nil
	}, nil); err != nil {
		t.Fatal(err)
	}
}

// The WARP page's two tests against Cloudflare: the WARP test and the
// WireGuard test each carry a request through WARP on their own protocol,
// whichever one WARP is set to.
func TestRealWarpPageTests(t *testing.T) {
	d := realWarpDaemon(t)
	s := &dashboardServer{d: d}
	for _, set := range []string{methodWarpOnly, methodWGOnly} {
		pickRoute(t, d, set)
		for _, body := range []string{`{}`, `{"protocol":"wg"}`} {
			rec := httptest.NewRecorder()
			s.handleWarpTest(rec, httptest.NewRequest(http.MethodPost, "/api/warp/test", strings.NewReader(body)))
			var got warpTestResult
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || !got.OK || got.IP == "" {
				t.Fatalf("set to %s, test %s: %d %s", set, body, rec.Code, rec.Body.String())
			}
			t.Logf("set to %s, test %s: ok in %d ms, exit %s %s %s", set, body, got.MS, got.IP, got.Colo, got.Country)
			if warp.Probe.Address() != "" {
				t.Fatal("a test's own engine kept running")
			}
		}
		warp.Default.Stop()
	}
}

// Each WARP-alone panel pick connects on the engine it names, and nothing
// else: one engine (Default) on its protocol, none through Mozilla, no test
// engine, and a site opened through the connection goes out through WARP.
// Picks that reach Mozilla need a Mozilla account, which these tests have
// not: they are covered by the fake engine's tests.
func TestRealPanelWarpAloneModes(t *testing.T) {
	d := realWarpDaemon(t)
	for _, mode := range []struct {
		method  string
		options []string
		proto   string
	}{
		{methodWarpOnly, nil, warp.ProtocolMasque},
		{methodWarpOnly, []string{optionGool}, warp.ProtocolGool},
		{methodWGOnly, nil, warp.ProtocolWG},
	} {
		t.Run(strings.Join(append([]string{mode.method}, mode.options...), "+"), func(t *testing.T) {
			pickRoute(t, d, mode.method, mode.options...)
			e := &proxyEngine{cfg: d.config(), upstream: proxy.ControllerConfig{Timeout: connectTimeout, Transports: proxy.TransportOrder("h2"), Sessions: 1}}
			t.Cleanup(e.endWakes)
			ctx, cancel := context.WithTimeout(e.wakeContext(), 4*time.Minute)
			defer cancel()
			controller, err := d.connectWarpOnly(ctx, e)
			if err != nil {
				t.Fatalf("connect: %v; the engine's last lines:\n%s", err, strings.Join(warp.Default.Info().Lines, "\n"))
			}
			defer controller.Close()
			if got := warp.Default.RunProtocol(); got != mode.proto {
				t.Fatalf("the engine runs %q, want %q", got, mode.proto)
			}
			if warp.Via.Address() != "" || warp.Probe.Address() != "" || !warpActive.Load() {
				t.Fatalf("engines: via=%q probe=%q active=%v", warp.Via.Address(), warp.Probe.Address(), warpActive.Load())
			}
			conn, err := controller.OpenTunnel("www.cloudflare.com:443")
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			tc := tls.Client(conn, &tls.Config{ServerName: "www.cloudflare.com"})
			_ = tc.SetDeadline(time.Now().Add(30 * time.Second))
			req, _ := http.NewRequest(http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
			if err := req.Write(tc); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(tc), req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			trace := map[string]string{}
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				if k, v, ok := strings.Cut(sc.Text(), "="); ok {
					trace[k] = v
				}
			}
			if trace["warp"] != "on" && trace["warp"] != "plus" {
				t.Fatalf("not through WARP: %v", trace)
			}
			t.Logf("exit ip=%s colo=%s loc=%s", trace["ip"], trace["colo"], trace["loc"])
		})
	}
}
