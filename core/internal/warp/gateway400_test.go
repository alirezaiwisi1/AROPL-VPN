package warp

import (
	"strings"
	"testing"
	"time"
)

// After a few "connect-ip status 400" answers in a row on one gateway, the
// engine gives the way up (the supervisor moves to the next one, in the
// same order); another gateway or a working tunnel starts the count again.
func TestGateway400sGiveTheWayUp(t *testing.T) {
	e := &Engine{}
	e.noteLine(time.Now(), "[-] using cloudflare edge 203.0.113.7")
	for i := 1; i < gateway400Limit; i++ {
		if e.noteGateway400() {
			t.Fatalf("gateway given up after %d of %d 400s", i, gateway400Limit)
		}
	}
	if !e.noteGateway400() {
		t.Fatalf("gateway not given up after %d 400s", gateway400Limit)
	}
	e.noteLine(time.Now(), "[-] using cloudflare edge 203.0.113.8")
	if e.noteGateway400() {
		t.Fatal("a new gateway inherited the old one's 400s")
	}
	e.clearGateway400()
	for i := 1; i < gateway400Limit; i++ {
		if e.noteGateway400() {
			t.Fatalf("a tunnel that works did not clear the count (%d)", i)
		}
	}
}

// The log line is what drives it: three 400s in the engine's output ask the
// supervisor for the next way once, not once per line.
func TestFollowAsksForAnotherWayAfter400s(t *testing.T) {
	e := &Engine{}
	lines := []string{"[2026-12-02T12:00:00Z INFO  aether::masque] [-] using cloudflare edge 203.0.113.7"}
	for i := 0; i < gateway400Limit; i++ {
		lines = append(lines, "[2026-12-02T12:00:01Z WARN  aether::masque] [-] MASQUE tunnel ended: h2 connect-ip status 400; reconnecting")
	}
	lines = append(lines, "[2026-12-02T12:00:02Z INFO  aether::socks] [+] socks5 server listening on 127.0.0.1:10830")
	asked, ready := 0, 0
	e.follow(strings.NewReader(strings.Join(lines, "\n")+"\n"), "127.0.0.1:10830",
		func() { ready++ }, func() { asked++ })
	if asked != 1 {
		t.Fatalf("asked for the next way %d times, want once after %d 400s", asked, gateway400Limit)
	}
	// The last line is a tunnel, so the count was cleared for the next run.
	if !e.Ready() || ready != 1 {
		t.Fatalf("ready=%t markReady=%d, want the listener line to mark it ready", e.Ready(), ready)
	}
}
