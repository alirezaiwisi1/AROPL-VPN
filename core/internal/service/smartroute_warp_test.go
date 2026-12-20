package service

import (
	"context"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/smartroute"
)

// A warp-wg winner goes on WARP alone: the wake takes connectWarpOnly for
// it, which sets warpActive so the calls go through WARP too (SPEC §2.2).
func TestSmartRouteWireGuardWinnerGoesThroughWarpAlone(t *testing.T) {
	d := raceEngine(t, "plain", "")
	e := d.currentEngine()
	pick := smartRoutePick{key: "cell:43235", cand: smartroute.Candidate{Transport: smartroute.TransportWarpWG}}
	if !d.smartRouteCarriesWarpAlone(pick) {
		t.Fatal("a warp-wg winner does not take WARP alone")
	}
	if _, err := d.connectWarpOnly(context.Background(), e); err != nil {
		t.Fatalf("connectWarpOnly: %v", err)
	}
	if !warpActive.Load() {
		t.Fatal("a warp-wg winner left warpActive false: the traffic stays on Mozilla")
	}
}
