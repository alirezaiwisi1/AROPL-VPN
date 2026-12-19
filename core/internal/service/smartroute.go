package service

import (
	"path/filepath"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/netfinger"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/smartroute"
	"github.com/armanlife/arman-vpn-client/core/internal/tlsdecoy"
)

// smartRouteFileName is the memory the supervisor keeps in the data folder
// (internal/smartroute, SPEC §4).
const smartRouteFileName = "smart-route.json"

// smartRouteState holds the daemon's supervisor: one per process, built on
// first use, so a test that never turns Smart Route on writes no file.
type smartRouteState struct {
	mu  sync.Mutex
	sup *smartroute.Supervisor
}

// supervisor returns the daemon's Smart Route supervisor, with the setting
// in force applied, or nil when the daemon has no data folder (a test
// Daemon built by hand).
func (d *Daemon) supervisor() *smartroute.Supervisor {
	if d.paths.Dir == "" {
		return nil
	}
	d.smart.mu.Lock()
	defer d.smart.mu.Unlock()
	if d.smart.sup == nil {
		path := filepath.Join(d.paths.Dir, smartRouteFileName)
		d.smart.sup = smartroute.NewSupervisor(path, d.config().Network.SmartRoute, nil)
	}
	// The setting may have changed since the last wake.
	d.smart.sup.SetEnabled(d.config().Network.SmartRoute)
	return d.smart.sup
}

// smartRoutePick is what one wake chose, for the report after it.
type smartRoutePick struct {
	key  string
	cand smartroute.Candidate
}

// smartRouteStart asks Smart Route which candidate this wake should use and
// applies it to the engine (SPEC §2.2, §3.5). A zero pick means Smart Route
// is off: the engine's own path decides.
func (d *Daemon) smartRouteStart(e *proxyEngine) smartRoutePick {
	sup := d.supervisor()
	if sup == nil || !sup.Enabled() {
		return smartRoutePick{}
	}
	key := netfinger.Key(netfinger.Get())
	c, err := sup.Choose(key)
	if err != nil {
		logx.Debug("smart route: no candidate key=%s err=%s", key, logx.Err(err))
		return smartRoutePick{}
	}
	applySmartRoute(e, c)
	logx.Info("smart route: chosen candidate=%s key=%s why=%q", c.ID, key, smartroute.Why(key))
	return smartRoutePick{key: key, cand: c}
}

// smartRouteDone records what the wake did with the candidate. The wake is
// the probe: one real request through the selected path, which is what
// SPEC §2.4 asks for without a second, shadow session.
func (d *Daemon) smartRouteDone(p smartRoutePick, ok bool, latency time.Duration) {
	if p.cand.ID == "" {
		return
	}
	if sup := d.supervisor(); sup != nil {
		sup.Report(p.key, p.cand, ok, latency)
	}
}

// applySmartRoute makes the engine's next connection use the candidate: its
// transport, and the decoy layer's Auto decision. A WARP candidate leaves
// the transport alone: WARP is not a proxy.transport, and the existing WARP
// fallback runs it (SPEC §13's risk table keeps WARP behind warp.Available).
func applySmartRoute(e *proxyEngine, c smartroute.Candidate) {
	tlsdecoy.SetAutoDecoy(c.Decoy())
	if trs := smartroute.HTTPTransports([]smartroute.Candidate{c}); len(trs) > 0 {
		e.upstream.Transports = proxy.TransportOrder(trs[0])
		e.transport = trs[0]
	}
}
