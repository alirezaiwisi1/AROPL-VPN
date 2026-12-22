package warp

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// The real engine's tests: Aether itself (ARMAN_VPN_REAL_WARP is its path)
// gets a tunnel from Cloudflare and carries a request, which Cloudflare's
// trace answers with warp=on. They need the internet, so they are skipped
// without the variable, or when WARP's API does not answer.
const realEngine = "ARMAN_VPN_REAL_WARP"

// realWarp sets the real engine up for one test, or skips it.
func realWarp(t *testing.T) {
	t.Helper()
	bin := os.Getenv(realEngine)
	if bin == "" {
		t.Skip(realEngine + " is not set: the real WARP engine's tests do not run")
	}
	if c, err := net.DialTimeout("tcp", "api.cloudflareclient.com:443", 5*time.Second); err != nil {
		t.Skipf("no way to WARP's API here: %v", err)
	} else {
		c.Close()
	}
	SetBinary(bin)
	t.Cleanup(func() { SetBinary("") })
}

// traceVia fetches Cloudflare's trace through the SOCKS5 proxy at socks.
func traceVia(t *testing.T, socks string) map[string]string {
	t.Helper()
	dialer, err := xproxy.SOCKS5("tcp", socks, nil, &net.Dialer{Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: dialer.(xproxy.ContextDialer).DialContext,
	}}
	resp, err := client.Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		t.Fatalf("the trace through the tunnel: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	trace := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			trace[k] = v
		}
	}
	return trace
}

// Each protocol the app offers (MASQUE, WireGuard, gool) gets a tunnel and
// carries a request through WARP; the engine's log fills the WARP page.
func TestRealEngineCarriesTraffic(t *testing.T) {
	realWarp(t)
	for _, proto := range []string{ProtocolMasque, ProtocolWG, ProtocolGool} {
		t.Run(proto, func(t *testing.T) {
			e := &Engine{}
			t.Cleanup(e.Stop)
			// The registration stays between runs, as on the phone.
			addr, err := e.StartProtocol(t.TempDir(), proto)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			start := time.Now()
			if err := e.WaitReady(ctx); err != nil {
				t.Fatalf("no tunnel: %v; the engine's last lines:\n%s", err, strings.Join(e.Info().Lines, "\n"))
			}
			trace := traceVia(t, addr)
			if trace["warp"] != "on" && trace["warp"] != "plus" {
				t.Fatalf("the request did not go through WARP: %v", trace)
			}
			if e.RunProtocol() != proto {
				t.Fatalf("ran %q", e.RunProtocol())
			}
			info := e.Info()
			t.Logf("%s: tunnel in %s, exit ip=%s colo=%s loc=%s; page exit %q colo %q", proto,
				time.Since(start).Round(time.Millisecond), trace["ip"], trace["colo"], trace["loc"], info.Exit, info.Colo)
			if info.Colo == "" {
				t.Errorf("the WARP page has no data center: %+v", info)
			}
		})
	}
}
