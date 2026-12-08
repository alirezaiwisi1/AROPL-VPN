package service

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// WARP through Mozilla, on "always through WARP" (the Telegram group calls
// switch) where WARP's gateways are blocked but Mozilla gets through
// (Hamrah-e Aval): Mozilla connects directly, and WARP's tunnel runs inside
// Mozilla's (warp.StartVia) for what only WARP carries, the routing rules'
// WARP sites and the UDP Mozilla does not (calls). Mozilla itself never goes
// through it.

// warpBeside is set while that tunnel is up (warpReady) and carries them.
var warpBeside atomic.Bool

// beside reports whether the engine's tunnel now runs through Mozilla.
func beside() bool {
	return warpBeside.Load() && warp.Default.Way() == warp.ViaMozilla && warp.Default.Address() != ""
}

// mozillaSOCKS is a local SOCKS5 proxy whose every connection goes to
// Mozilla's current session, never routed: the routing rules would send
// WARP's own gateway connections back into WARP.
type mozillaSOCKS struct {
	once sync.Once
	addr string
	err  error
}

func (d *Daemon) mozillaProxy() (string, error) {
	m := &d.mozillaSOCKS
	m.once.Do(func() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			m.err = err
			return
		}
		s := proxy.NewSOCKSServer(mozillaOnly{d}, config.HandshakeTimeout, config.IdleTimeout, 64)
		s.AllowUDP = func(string, string) bool { return false } // WARP's h2 tunnel is TCP
		go proxy.ServeSOCKS(ln, s)
		go func() { <-d.stop; _ = ln.Close() }()
		m.addr = ln.Addr().String()
	})
	return m.addr, m.err
}

// mozillaOnly opens tunnels on the engine's current Mozilla session, and
// none while Mozilla goes through WARP (the loop WARP → Mozilla → WARP).
type mozillaOnly struct{ d *Daemon }

func (m mozillaOnly) OpenTunnel(authority string) (net.Conn, error) {
	e := m.d.currentEngine()
	if e == nil || warpActive.Load() {
		return nil, errProxyNotRunning
	}
	c := e.reserve()
	if c == nil {
		return nil, errProxyNotRunning
	}
	release := e.releaseFunc()
	conn, err := c.OpenTunnel(authority)
	if err != nil {
		release()
		return nil, err
	}
	return releasingConn(conn, release), nil
}

// viaMozillaHere reports whether WARP got through only inside Mozilla on
// this network before.
func (d *Daemon) viaMozillaHere(ctx context.Context) bool {
	return evasion.NetworkMemory().Start(warpDir(), d.operator(ctx).key) == evasion.ViaMozilla
}

// connectBeside connects to Mozilla directly and starts WARP through it.
// A failure leaves the engine as it was, for the caller to wait on.
func (d *Daemon) connectBeside(ctx context.Context, connect func(context.Context) (*proxy.Controller, error)) (*proxy.Controller, error) {
	warpActive.Store(false)
	// An older run through Mozilla goes, flag and all: else warpReady of the
	// new run would find the flag set and not route through it. A search
	// the direct way goes on until Mozilla connects (StartVia ends it).
	warpBeside.Store(false)
	warp.Default.StopVia()
	if err := configureAPIRelay(d.config().Network); err != nil {
		return nil, err
	}
	logx.Info("WARP: its gateways do not answer here; Mozilla directly, and WARP through Mozilla for calls")
	controller, err := connect(proxy.OneGuardianRound(ctx))
	if err != nil {
		return nil, err
	}
	d.startBeside()
	return controller, nil
}

// startBeside starts the engine through Mozilla; warpReady turns it on
// once it has a tunnel.
func (d *Daemon) startBeside() {
	addr, err := d.mozillaProxy()
	if err == nil {
		_, err = warp.Default.StartVia(warpDir(), addr)
	}
	if err != nil {
		logx.Warn("WARP: through Mozilla failed to start err=%s", logx.Err(err))
	}
}

// endBeside stops WARP through Mozilla: another network, the proxy off, or
// the mode changed. Also a run still without a tunnel (warpBeside unset).
func endBeside(n config.Network) {
	on := warpBeside.Swap(false)
	warp.Default.StopVia()
	if !on {
		return
	}
	if err := configureAPIRelay(n); err != nil {
		logx.Warn("WARP: going back to direct connections failed err=%s", logx.Err(err))
	}
	logx.Info("WARP through Mozilla stopped")
}
