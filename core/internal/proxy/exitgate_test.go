package proxy

import (
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// exitSession is a pool connection whose exit check reaches a test server
// that reports this connection's exit IP; other tunnels are only counted.
type exitSession struct {
	fakeProxySession
	exit string // the test server's address
}

func (s *exitSession) OpenTunnel(authority string) (net.Conn, error) {
	if authority == "example.com:443" {
		return net.Dial("tcp", s.exit)
	}
	return s.fakeProxySession.OpenTunnel(authority)
}

// exitGatePool is a pool of connections whose exits report ips ("" for a
// check that fails).
func exitGatePool(t *testing.T, ips ...string) (*proxySessionPool, []*exitSession) {
	t.Helper()
	return exitGatePoolAnswering(t, func(i int) string { return ips[i] }, len(ips))
}

// exitGatePoolAnswering is exitGatePool with each answer asked of ip as it
// comes.
func exitGatePoolAnswering(t *testing.T, ip func(int) string, n int) (*proxySessionPool, []*exitSession) {
	t.Helper()
	roots := x509.NewCertPool()
	sessions := make([]*exitSession, n)
	for i := range n {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			answer := ip(i)
			if answer == "" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			fmt.Fprintf(w, "ip=%s\nloc=NL\n", answer)
		}))
		t.Cleanup(server.Close)
		roots.AddCert(server.Certificate())
		sessions[i] = &exitSession{exit: server.Listener.Addr().String()}
	}
	oldRoots, oldURLs, oldRetries := exitProbeRoots, exitCheckIPv4URLs, exitGateRetries
	t.Cleanup(func() { exitProbeRoots, exitCheckIPv4URLs, exitGateRetries = oldRoots, oldURLs, oldRetries })
	exitProbeRoots, exitCheckIPv4URLs = roots, []string{"https://example.com/cdn-cgi/trace"}
	exitGateRetries = nil // one check, unless a test asks again

	next := 0
	pool, err := newProxySessionPool(n, func() (proxySession, error) {
		next++
		return sessions[next-1], nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	return pool, sessions
}

// used opens one TUN tunnel to each of 30 hosts and reports how many
// connections carried them.
func used(t *testing.T, pool *proxySessionPool, sessions []*exitSession) int {
	t.Helper()
	for i := range 30 {
		conn, err := pool.OpenTunnelForClient(fmt.Sprintf("host%d.example:443", i), "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
	}
	n := 0
	for _, s := range sessions {
		if s.openCount.Load() > 0 {
			n++
		}
	}
	return n
}

func TestExitGateSpreadsOnlyWhenAllExitsMatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ips    []string
		spread bool
	}{
		{"same exit", []string{"203.0.113.8", "203.0.113.8", "203.0.113.8"}, true},
		{"another exit", []string{"203.0.113.8", "203.0.113.8", "203.0.113.9"}, false},
		{"check failed", []string{"203.0.113.8", "", "203.0.113.8"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, sessions := exitGatePool(t, tc.ips...)
			pool.checkExits()
			if got := pool.spread.Load(); got != tc.spread {
				t.Fatalf("spread = %v, want %v", got, tc.spread)
			}
			want := 1
			if tc.spread {
				want = len(sessions)
			}
			if got := used(t, pool, sessions); got != want {
				t.Fatalf("tunnels went over %d connections, want %d", got, want)
			}
		})
	}
}

// One destination host stays on one connection while spreading.
func TestExitGatePinsEachHost(t *testing.T) {
	pool, sessions := exitGatePool(t, "203.0.113.8", "203.0.113.8", "203.0.113.8")
	pool.checkExits()
	for range 5 {
		for _, authority := range []string{"a.example:443", "a.example:80"} {
			conn, err := pool.OpenTunnelForClient(authority, "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
		}
	}
	n := 0
	for _, s := range sessions {
		if s.openCount.Load() > 0 {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("one host went over %d connections", n)
	}
}

// A connection replaced after the check is unchecked: no spreading until
// it is checked, and a check that started before it is dropped.
func TestExitGateStopsSpreadingForANewConnection(t *testing.T) {
	pool, _ := exitGatePool(t, "203.0.113.8", "203.0.113.8", "203.0.113.8")
	pool.checkExits()
	if !pool.spread.Load() {
		t.Fatal("expected spreading after a matching check")
	}
	pooled := pool.slot(1)
	pool.mu.Lock()
	pool.sessions[1] = nil
	pool.mu.Unlock()
	pooled.retire()
	// replenishSlot puts a new connection in (exitGate off: no check).
	pool.create = func() (proxySession, error) { return &fakeProxySession{}, nil }
	pool.replenishSlot(1)
	if pool.spread.Load() {
		t.Fatal("spreading over a connection whose exit was not checked")
	}
}

// A check that could not ask every connection is made again: on a weak link
// one probe timing out must not keep spreading off for the whole session.
func TestExitGateAsksAgainAfterAFailedCheck(t *testing.T) {
	var asked atomic.Int32
	pool, _ := exitGatePoolAnswering(t, func(i int) string {
		if i == 1 && asked.Add(1) == 1 {
			return "" // the first answer of connection 2 fails
		}
		return "203.0.113.8"
	}, 3)
	exitGateRetries = []time.Duration{10 * time.Millisecond}
	pool.checkExits()
	if !pool.spread.Load() || asked.Load() != 2 {
		t.Fatalf("spread=%v after %d checks of connection 2, want on after 2", pool.spread.Load(), asked.Load())
	}
}
