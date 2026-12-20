package service

import (
	"context"
	"path/filepath"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/netfinger"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/smartroute"
	"github.com/armanlife/arman-vpn-client/core/internal/tlsdecoy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// smartRouteFileName is the memory the supervisor keeps in the data folder
// (internal/smartroute, SPEC §4).
const smartRouteFileName = "smart-route.json"

// smartRouteState holds the daemon's supervisor: one per process, built on
// first use, so a test that never turns Smart Route on writes no file.
type smartRouteState struct {
	mu  sync.Mutex
	sup *smartroute.Supervisor
	// rebuilds are the times an upstream session was rebuilt in a row,
	// inside smartDeadWindow.
	rebuilds []time.Time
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
func (d *Daemon) smartRouteStart(ctx context.Context, e *proxyEngine) smartRoutePick {
	sup := d.supervisor()
	if sup == nil || !sup.Enabled() {
		smartRouteWG.Store(false) // off: network.warp_protocol again
		return smartRoutePick{}
	}
	key := netfinger.Key(netfinger.Get())
	c, err := sup.Choose(key)
	if err != nil {
		logx.Debug("smart route: no candidate key=%s err=%s", key, logx.Err(err))
		d.smartRouteUseWG(false)
		return smartRoutePick{}
	}
	applySmartRoute(e, c)
	// A WireGuard candidate starts the engine with --wg now, and one real
	// request through its tunnel says whether it works (SPEC §2.4). A wake
	// that ended (the network changed, the user disconnected) says nothing
	// of the candidate.
	if ok, _ := d.smartRouteWarpProbe(ctx, c); !ok {
		if ctx.Err() == nil {
			d.smartRouteFailed(smartRoutePick{key: key, cand: c})
		}
		return smartRoutePick{}
	}
	logx.Info("smart route: chosen candidate=%s key=%s why=%q", c.ID, key, smartroute.Why(key))
	return smartRoutePick{key: key, cand: c}
}

// smartRouteWarpProbe runs the WARP engine with WireGuard for a candidate
// that needs it, waits for its tunnel, and sends one real request through
// it (SPEC §2.4). Other candidates need no probe: the wake is theirs. It
// returns whether the path works, and how long the probe took. A winner
// that is not WireGuard, or a probe that fails, gives the user's WARP
// protocol back: --wg is the probe's, not a setting.
func (d *Daemon) smartRouteWarpProbe(ctx context.Context, c smartroute.Candidate) (bool, time.Duration) {
	if !c.WarpWG() || !warp.Available() {
		d.smartRouteUseWG(false)
		return true, 0
	}
	ctx, cancel := context.WithTimeout(ctx, warpReadyWait)
	defer cancel()
	started := time.Now()
	if err := d.smartRouteUseWG(true); err != nil {
		d.smartRouteUseWG(false)
		logx.Warn("smart route: the WireGuard engine did not start candidate=%s err=%s", c.ID, logx.Err(err))
		return false, 0
	}
	if _, err := d.startWarp(ctx); err != nil {
		d.smartRouteUseWG(false)
		logx.Warn("smart route: the WireGuard engine did not start candidate=%s err=%s", c.ID, logx.Err(err))
		return false, 0
	}
	if err := warp.Default.WaitReady(ctx); err != nil {
		d.smartRouteUseWG(false)
		logx.Warn("smart route: the WireGuard engine got no tunnel candidate=%s err=%s", c.ID, logx.Err(err))
		return false, 0
	}
	if res := testWarp(ctx, warp.Default.Address()); !res.OK {
		d.smartRouteUseWG(false)
		logx.Warn("smart route: a request through WireGuard failed candidate=%s err=%s", c.ID, res.Error)
		return false, 0
	}
	logx.Info("smart route: WireGuard carries a request candidate=%s took=%s", c.ID, time.Since(started).Round(time.Millisecond))
	return true, time.Since(started)
}

// smartRouteUseWG holds the WARP engine on --wg for a WireGuard candidate,
// or gives the user's network.warp_protocol back. warp.SetProtocol alone
// only changes the next start: a protocol that changes goes through
// configureAPIRelay, which stops the running engine (and routes directly
// until WARP is used again), so startWarp never reuses an engine on the
// other protocol.
func (d *Daemon) smartRouteUseWG(on bool) error {
	smartRouteWG.Store(on)
	n := d.config().Network
	if warp.Protocol() == warpProtocolFor(n) {
		return nil
	}
	err := configureAPIRelay(n)
	if err != nil && !on {
		logx.Warn("smart route: giving the WARP protocol back failed err=%s", logx.Err(err))
	}
	return err
}

// smartRouteCarriesWarpAlone reports whether this wake goes on WARP alone:
// network.warp_only, or a warp-wg winner (all traffic through WARP, UDP and
// calls too). The wake then uses connectWarpOnly (SPEC §2.2).
func (d *Daemon) smartRouteCarriesWarpAlone(p smartRoutePick) bool {
	return warpOnly(d.config().Network) || p.cand.Transport == smartroute.TransportWarpWG
}

// smartRouteFailed records a failed candidate and asks the supervisor for
// the next one. The next wake's Choose takes it: the failover's dwell time
// and switch budget decide whether the move is allowed (failover.go).
func (d *Daemon) smartRouteFailed(p smartRoutePick) {
	if p.cand.ID == "" {
		return
	}
	sup := d.supervisor()
	if sup == nil {
		return
	}
	sup.Report(p.key, p.cand, false, 0)
	if next, ok := sup.Next(p.key, p.cand); ok {
		logx.Warn("smart route: moving from %s to %s on %s", p.cand.ID, next.ID, p.key)
		return
	}
	// Nothing left to switch to: wait the backoff before the ladder again.
	sup.Failed()
	logx.Warn("smart route: no candidate left on %s; waiting %ds", p.key, sup.RetryIn())
}

// smartRouteDead is one upstream session ending and being rebuilt. Two in
// ten minutes means the path itself is gone: the current candidate is
// marked failed, and the next wake takes another one (SPEC §5.1, §5.2).
func (d *Daemon) smartRouteDead(e *proxyEngine) {
	sup := d.supervisor()
	if sup == nil || !sup.Enabled() {
		return
	}
	now := time.Now()
	d.smart.mu.Lock()
	keep := d.smart.rebuilds[:0]
	for _, t := range d.smart.rebuilds {
		if now.Sub(t) < smartDeadWindow {
			keep = append(keep, t)
		}
	}
	d.smart.rebuilds = append(keep, now)
	dead := len(d.smart.rebuilds) >= smartDeadRebuilds
	d.smart.mu.Unlock()
	if !dead {
		return
	}
	key := netfinger.Key(netfinger.Get())
	c, err := sup.Choose(key)
	if err != nil {
		return
	}
	d.smartRouteFailed(smartRoutePick{key: key, cand: c})
}

// smartDeadRebuilds is how many session rebuilds inside smartDeadWindow mean
// the path is dead.
const (
	smartDeadRebuilds = 2
	smartDeadWindow   = 10 * time.Minute
)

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
