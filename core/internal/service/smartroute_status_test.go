package service

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/smartroute"
)

// TestStatusCarriesSmartRoute is the status test of SPEC §11.1: GET
// /api/status carries smart_route with the fields the app reads.
func TestStatusCarriesSmartRoute(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.Network.SmartRoute = true
	if _, err := d.supervisor().Choose("cell:43235"); err != nil {
		t.Fatalf("choose: %v", err)
	}
	view, err := d.StatusView()
	if err != nil {
		t.Fatal(err)
	}
	if view.SmartRoute == nil || !view.SmartRoute.Enabled {
		t.Fatalf("smart_route missing or off: %+v", view.SmartRoute)
	}
	if view.SmartRoute.Candidate != "mozilla-h2" || view.SmartRoute.Transport != "HTTP/2" {
		t.Fatalf("candidate = %+v, want the ladder's first", view.SmartRoute)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	sr, ok := fields["smart_route"].(map[string]any)
	if !ok {
		t.Fatalf("no smart_route in %s", raw)
	}
	for _, key := range []string{"enabled", "state", "candidate", "transport", "technique", "why", "since", "retry_in"} {
		if _, ok := sr[key]; !ok {
			t.Fatalf("smart_route has no %q: %v", key, sr)
		}
	}
}

// TestSmartRouteIsOnByDefault is task 17's flip: a fresh install chooses.
// network.smart_route = false restores the engine's own path.
func TestSmartRouteIsOnByDefault(t *testing.T) {
	d := newTestDaemon(t)
	if !d.config().Network.SmartRoute {
		t.Fatal("network.smart_route is off by default")
	}
	if _, err := d.supervisor().Choose("cell:43235"); err != nil {
		t.Fatalf("choose with Smart Route on: %v", err)
	}
	d.cfg.Network.SmartRoute = false
	if _, err := d.supervisor().Choose("cell:43235"); !errors.Is(err, smartroute.ErrDisabled) {
		t.Fatalf("choose with Smart Route off = %v, want ErrDisabled", err)
	}
}
