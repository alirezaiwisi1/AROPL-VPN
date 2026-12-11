package proxy

import (
	"testing"
	"time"
)

// Replacements of slots that died together are spaced by slot, so the
// server is not asked for three sessions in one instant.
func TestReplacementStagger(t *testing.T) {
	for i, want := range map[int]time.Duration{
		0: 0,
		1: 300 * time.Millisecond,
		2: 600 * time.Millisecond,
		3: 900 * time.Millisecond,
	} {
		if got := replenishDelay(i); got != want {
			t.Errorf("replenishDelay(%d) = %s, want %s", i, got, want)
		}
	}
}

// A new UDP flow goes to the least loaded connection: flows live and die
// with their connection, so piling every flow on the first one makes its
// loss take a voice call and every other flow with it.
func TestNewUDPFlowGoesToTheLeastLoadedConnection(t *testing.T) {
	busy := &udpH2Conn{maxStreams: 10}
	idle := &udpH2Conn{maxStreams: 10}
	busy.openFlows.Store(4)
	idle.openFlows.Store(1)
	u := &udpUpstream{conns: []*udpH2Conn{busy, idle}, server: "p.example:443"}
	got, err := u.usable("p.example:443")
	if err != nil {
		t.Fatal(err)
	}
	if got != idle {
		t.Fatalf("new flow went to the connection with %d flows, want the one with %d", got.flows(), idle.flows())
	}
}
