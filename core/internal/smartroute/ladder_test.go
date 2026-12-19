package smartroute

import "testing"

// TestLadderIsWellFormed checks the table: every ID exists, no row repeats
// one, and neither HTTP/3 nor WireGuard is in a default ladder
// (docs/smart-route/SPEC.md §2.2).
func TestLadderIsWellFormed(t *testing.T) {
	for _, r := range ladders {
		seen := map[string]bool{}
		for _, id := range r.Order {
			c, ok := ByID(id)
			if !ok {
				t.Fatalf("%q: unknown candidate %q", r.Key, id)
			}
			if seen[id] {
				t.Fatalf("%q: %q twice", r.Key, id)
			}
			seen[id] = true
			if c.Transport == TransportH3 {
				t.Fatalf("%q: HTTP/3 must not be in a ladder", r.Key)
			}
			if c.Transport == "warp-wg" {
				t.Fatalf("%q: WireGuard must not be in a ladder", r.Key)
			}
		}
		if len(r.Order) == 0 || r.Why == "" {
			t.Fatalf("%q: empty row or no reason", r.Key)
		}
	}
}

// TestLadderPrefersTheLongestPrefix checks the per-operator lookup: an
// Irancell key takes the Irancell row, a Wi-Fi key the Wi-Fi row, and a key
// nothing names the last row.
func TestLadderPrefersTheLongestPrefix(t *testing.T) {
	for _, tc := range []struct{ key, first string }{
		{"cell:43235", "mozilla-h2"},
		{"cell:43211", "mozilla-h2"},
		{"wifi:198.51.100.", "mozilla-h2"},
		{"unknown", "mozilla-h2"},
	} {
		c := Ladder(tc.key)
		if len(c) == 0 || c[0].ID != tc.first {
			t.Fatalf("%q: first is %v, want %q", tc.key, c, tc.first)
		}
	}
	if got := Why("cell:43235"); got == "" || got == Why("wifi:10.0.0.") {
		t.Fatalf("the reasons are not per key: %q", got)
	}
}

// TestLadderGateDropsUnavailable checks that a candidate the build cannot
// use is skipped silently.
func TestLadderGateDropsUnavailable(t *testing.T) {
	keep := func(c Candidate) bool { return c.Transport != TransportWarpMasque }
	for _, c := range LadderGate("cell:43235", keep) {
		if c.Transport == TransportWarpMasque {
			t.Fatalf("%q survived the gate", c.ID)
		}
	}
}

// TestHTTPTransports checks the mapping to proxy.transport: Mozilla
// candidates give their transport, once, and WARP gives none.
func TestHTTPTransports(t *testing.T) {
	got := HTTPTransports(Ladder("cell:43235"))
	if len(got) != 2 || got[0] != TransportH2 || got[1] != TransportH1 {
		t.Fatalf("transports = %v, want [h2 h1]", got)
	}
}
