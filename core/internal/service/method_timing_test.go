package service

// Method connect timing harness (Task A).
//
// It measures the part of a connect that runs on the machine itself, on
// loopback, in a sandbox: how long a tap's settings write and save take, and
// how long the local proxy takes to answer again after it. There is no
// Mozilla session and no WARP gateway here, so what a connect waits for
// after that cannot be timed, and neither can a reconnect after the network
// changed: those are phone measurements, in docs/notes/05-test-plan.md.
//
// It is a harness, not a pass/fail test: it prints one TIMING line per route
// and only runs when asked, so a normal `go test ./...` is unchanged:
//
//	AROPL_TIMING_LABEL=fixed AROPL_TIMING_ROUNDS=25 \
//	  go test ./internal/service/ -run TestMethodConnectTimingHarness -count=1 -v
//
// The routes come from the core's own list (method.go). AROPL_TIMING_ROUNDS
// (default 25) is how many times each route is tapped.

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
)

// timingRoutes is every route the panel can tap, read from the core's own
// list rather than written out here: every way with the route its settings
// name, and every switch of its box turned on by itself. A switch this build
// does not have (the SNI decoy needs Linux sockets and TCP) is not listed,
// and neither is a way this build lacks.
func timingRoutes() []string {
	ways, _ := methodChoices(config.Default())
	var out []string
	for _, w := range ways {
		base, ok := withMethod(config.Default(), w.ID)
		if !ok {
			continue
		}
		out = append(out, routeOf(base))
		for _, o := range shownOptions(base) {
			if o.on(base) {
				continue // already on in the way's own route
			}
			next, ok := withOption(base, o.id, true)
			if !ok {
				continue
			}
			if r := routeOf(next); r != "" && !timingHasRoute(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

func timingHasRoute(list []string, route string) bool {
	for _, r := range list {
		if r == route {
			return true
		}
	}
	return false
}

// timingLocalListener reports whether this route runs the local SOCKS5 proxy,
// whose listener is what the ready figure waits for. A WARP-only route is
// carried by the WARP engine, a separate program this test binary does not
// start, so only a restart is timed for it.
func timingLocalListener(route string) bool {
	way := route
	if i := strings.IndexByte(route, '+'); i >= 0 {
		way = route[:i]
	}
	// WARP alone is the one way carried by the WARP engine, a separate
	// program this test binary does not start.
	return way != methodWarpOnly
}

func TestMethodConnectTimingHarness(t *testing.T) {
	if os.Getenv("AROPL_TIMING_ROUNDS") == "" && os.Getenv("AROPL_TIMING_LABEL") == "" {
		t.Skip("harness: set AROPL_TIMING_ROUNDS (and AROPL_TIMING_LABEL) to run it")
	}
	withWarp(t)
	rounds := 25
	if v := os.Getenv("AROPL_TIMING_ROUNDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("AROPL_TIMING_ROUNDS=%q is not a count", v)
		}
		rounds = n
	}
	label := os.Getenv("AROPL_TIMING_LABEL")
	if label == "" {
		label = "unlabelled"
	}
	routes := timingRoutes()

	d := newTestDaemon(t)
	d.mu.Lock()
	d.cfg.Dashboard.Listen = "127.0.0.1:0"
	d.mu.Unlock()
	addTestAccount(t, d, "Main")
	done := make(chan error, 1)
	go func() { done <- d.Run() }()
	stopped := false
	defer func() {
		if !stopped {
			d.Shutdown()
			<-done
		}
	}()
	c := newDashboardClient(t, d)

	// The proxy is up before the first route is timed.
	waitForCondition(t, 15*time.Second, func() bool { return !timingProxyStarted(t, c).IsZero() })
	t.Logf("TIMING label=%s rounds=%d routes=%d list=%s", label, rounds, len(routes), strings.Join(routes, ","))

	for _, route := range routes {
		var apply []time.Duration
		var restarts int
		var times []time.Duration
		for round := 0; round < rounds; round++ {
			before := timingProxyStarted(t, c)
			started := time.Now()
			rec := c.do(http.MethodPost, "/api/method", map[string]any{"method": route})
			apply = append(apply, time.Since(started))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s answered %d: %s", route, rec.Code, rec.Body)
			}
			// proxy_restarted says whether this tap actually restarted the
			// engine: a tap that changed nothing has nothing to wait for.
			restarted := false
			if body := decodeBody[map[string]any](t, rec); body != nil {
				if v, ok := body["proxy_restarted"].(bool); ok && v {
					restarted = true
				}
			}
			if !restarted {
				if round == 0 {
					times = append(times, time.Since(started))
				}
				continue
			}
			restarts++
			if !timingLocalListener(route) || round >= 3 {
				continue
			}
			got, ok := timingWaitForStart(t, c, before, started, 4*time.Second)
			if !ok {
				t.Logf("TIMING label=%s route=%s ready=no-fresh-start-in-4s", label, route)
				continue
			}
			times = append(times, got)
		}
		t.Logf("TIMING label=%s route=%s apply_n=%d apply_p50=%s apply_max=%s restarts=%d ready_n=%d ready_p50=%s ready_max=%s",
			label, route, len(apply), timingP50(apply), timingMax(apply), restarts, len(times), timingP50(times), timingMax(times))
	}
	stopped = true
	d.Shutdown()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not return after Shutdown")
	}
}

// timingWaitForStart waits for a listener that came up for this tap, that is
// one restarted later than before, and answers over TCP.
func timingWaitForStart(t *testing.T, c *dashboardClient, before time.Time, started time.Time, cap time.Duration) (time.Duration, bool) {
	t.Helper()
	limit := time.Now().Add(cap)
	for time.Now().Before(limit) {
		view := decodeBody[StatusView](t, c.do(http.MethodGet, "/api/status", nil))
		if view.Proxy != nil && !view.Proxy.StartedAt.IsZero() && !view.Proxy.StartedAt.Equal(before) &&
			timingListenAnswers(view.Proxy.Listen) {
			return time.Since(started), true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return 0, false
}

func timingProxyStarted(t *testing.T, c *dashboardClient) time.Time {
	t.Helper()
	view := decodeBody[StatusView](t, c.do(http.MethodGet, "/api/status", nil))
	if view.Proxy == nil {
		return time.Time{}
	}
	return view.Proxy.StartedAt
}

// timingListenAnswers dials the address the status names, as an app on the
// phone would, to see the proxy is really up rather than only reported.
func timingListenAnswers(addr string) bool {
	if addr == "" {
		return false
	}
	conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func timingP50(d []time.Duration) string {
	if len(d) == 0 {
		return "n/a"
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return fmt.Sprintf("%.2fms", float64(s[len(s)/2])/float64(time.Millisecond))
}

func timingMax(d []time.Duration) string {
	if len(d) == 0 {
		return "n/a"
	}
	max := d[0]
	for _, v := range d {
		if v > max {
			max = v
		}
	}
	return fmt.Sprintf("%.2fms", float64(max)/float64(time.Millisecond))
}
