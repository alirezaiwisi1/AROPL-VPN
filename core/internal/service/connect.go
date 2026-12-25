package service

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/netstate"
	"github.com/armanlife/arman-vpn-client/core/internal/proxy"
)

// An explicit connect owns its first wake and one retry within connectWindow.
// A wake can already try more than one endpoint or transport. With WARP
// allowed it has connectWindowWarp: the direct try (about 25 s), a WARP
// search on a new network, and the connection through WARP. The search
// goes on across the wakes, through every way (evasion.Tunnels: six, up to
// 45 s each, seven with the user's server name), so the window holds them
// all; a network that connects sooner is not held by it. Through WARP
// alone, or always through it, there is no direct way to fall back on,
// and it has connectWindowWarpOnly. A wake WARP failed (searching, or its
// tunnel lost) does not count against the retry: WARP keeps at it within
// the window.
var (
	connectWindow         = time.Minute
	connectWindowWarp     = 6 * time.Minute
	connectWindowWarpOnly = 10 * time.Minute
)

const (
	connectWakeLimit  = 2
	connectPoll       = 200 * time.Millisecond
	connectRetryDelay = 2 * time.Second
)

type connectAttempt struct {
	ctx            context.Context
	cancel         context.CancelFunc
	timeout        *time.Timer
	timedOut       atomic.Bool
	raceGeneration atomic.Uint64
	failures       int // guarded by Daemon.mu
}

type connectAttemptContext struct {
	context.Context
	deadline time.Time
}

func (c connectAttemptContext) Deadline() (time.Time, bool) { return c.deadline, true }

func connectWindowFor(n config.Network) time.Duration {
	switch {
	case warpOnly(n), warpAlways(n):
		return connectWindowWarpOnly
	case warpWanted(n):
		return connectWindowWarp
	default:
		return connectWindow
	}
}

// replaceConnectAttemptLocked renews a pending attempt for the route being
// saved. warpTransitionMu and d.mu must be held, in that order.
func (d *Daemon) replaceConnectAttemptLocked(n config.Network) *connectAttempt {
	d.endConnectLocked()
	base, cancel := context.WithCancel(context.Background())
	ctx := connectAttemptContext{Context: base, deadline: time.Now().Add(connectWindowFor(n))}
	attempt := &connectAttempt{ctx: ctx, cancel: cancel}
	d.connectAttempt, d.connectFailure = attempt, ""
	attempt.timeout = time.AfterFunc(time.Until(ctx.deadline), func() { d.expireConnectAttempt(attempt) })
	return attempt
}

// expireConnectAttempt serializes the attempt deadline with WARP publication.
func (d *Daemon) expireConnectAttempt(attempt *connectAttempt) {
	warpTransitionMu.Lock()
	d.mu.Lock()
	d.expireConnectAttemptLocked(attempt)
	d.mu.Unlock()
	warpTransitionMu.Unlock()
}

// expireConnectAttemptLocked requires warpTransitionMu followed by d.mu.
func (d *Daemon) expireConnectAttemptLocked(attempt *connectAttempt) {
	if d.connectAttempt == attempt && attempt.ctx.Err() == nil {
		attempt.timedOut.Store(true)
		attempt.raceGeneration.Add(1)
		attempt.cancel()
	}
}

func (d *Daemon) renewConnectAttemptLocked(n config.Network) *connectAttempt {
	if d.connectAttempt == nil || d.off {
		return nil
	}
	return d.replaceConnectAttemptLocked(n)
}

func (d *Daemon) startConnectAttempt(attempt *connectAttempt) {
	go d.retryConnect(attempt)
	go d.watchConnect(attempt)
}

// Connect turns the proxy on for the user of an app, and gives the connect
// up after connectWindow (connectWindowWarp with WARP allowed) unless it
// reaches Mozilla.
func (d *Daemon) Connect() {
	warpTransitionMu.Lock()
	d.mu.Lock()
	network := d.cfg.Network
	attempt := d.replaceConnectAttemptLocked(network)
	d.autoConnect = nil
	d.lastTest = nil
	wasOff := d.off
	d.off = false
	d.mu.Unlock()
	warpTransitionMu.Unlock()
	d.clearWarpFallback(context.Background(), d.config().Network)
	if wasOff {
		logx.Info("proxy turned on=true")
		d.RequestRestart()
	}
	d.startConnectAttempt(attempt)
}

// markConnected completes an explicit connect only for the current engine.
func (d *Daemon) markConnected(engine *proxyEngine, attempt *connectAttempt) {
	warpTransitionMu.Lock()
	defer warpTransitionMu.Unlock()
	d.mu.Lock()
	defer d.mu.Unlock()
	if attempt != nil && d.connectAttempt == attempt && d.engine == engine && !d.off && attempt.ctx.Err() == nil {
		d.endConnectSucceededLocked(attempt)
	}
}

// ConnectPending reports that the explicit connection can still retry.
func (d *Daemon) ConnectPending() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.connectAttempt != nil
}

// endConnect ends a connect attempt: the user acted.
func (d *Daemon) endConnect() {
	warpTransitionMu.Lock()
	d.mu.Lock()
	d.endConnectLocked()
	d.mu.Unlock()
	warpTransitionMu.Unlock()
}

// endConnectLocked requires warpTransitionMu followed by d.mu.
func (d *Daemon) endConnectLocked() {
	if attempt := d.connectAttempt; attempt != nil {
		attempt.raceGeneration.Add(1)
		if attempt.timeout != nil {
			attempt.timeout.Stop()
		}
		attempt.cancel()
		d.connectAttempt = nil
	}
}

// endConnectSucceededLocked ends only the retry context: the WARP race that
// this successful wake started may finish selecting its tunnel.
func (d *Daemon) endConnectSucceededLocked(attempt *connectAttempt) {
	if d.connectAttempt == attempt {
		if attempt.timeout != nil {
			attempt.timeout.Stop()
		}
		attempt.cancel()
		d.connectAttempt = nil
	}
}

func (d *Daemon) cancelConnectAttempt(attempt *connectAttempt) {
	warpTransitionMu.Lock()
	d.mu.Lock()
	if d.connectAttempt == attempt {
		d.endConnectLocked()
	}
	d.mu.Unlock()
	warpTransitionMu.Unlock()
}

// retryConnect drives the same wake path as client traffic. It respects
// wakeRetryAt and shares the wake lock with any incoming client or test.
func (d *Daemon) retryConnect(attempt *connectAttempt) {
	ticker := time.NewTicker(connectPoll)
	defer ticker.Stop()
	for attempt.ctx.Err() == nil {
		if engine := d.currentEngine(); engine != nil {
			if _, release, err := d.useController(engine, wakeForClient); err == nil {
				release()
				d.markConnected(engine, attempt)
				return
			}
		}
		select {
		case <-d.stop:
			return
		case <-attempt.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (d *Daemon) watchConnect(attempt *connectAttempt) {
	select {
	case <-d.stop:
		d.cancelConnectAttempt(attempt)
		return
	case <-attempt.ctx.Done():
	}
	if !attempt.timedOut.Load() {
		return
	}
	// A still-running call has no confirmed cause. Use a neutral final
	// message unless the supervisor knows what prevented it from starting.
	d.mu.Lock()
	reason := proxy.FailureOther
	switch d.state.Code {
	case CodeWaitingForNetwork:
		reason = proxy.FailureNoNetwork
	case CodeNoAccounts, CodeNoUsableAccount:
		reason = proxy.FailureNoAccount
	}
	d.mu.Unlock()
	if netstate.ReportedDown() {
		reason = proxy.FailureNoNetwork
	}
	d.failConnect(attempt, reason)
}

// noteConnectFailure counts actual wakes, not requests rejected during
// backoff. A quota or account error that cannot improve soon ends the wait.
func (d *Daemon) noteConnectFailure(engine *proxyEngine, attempt *connectAttempt, code string, lasting bool) {
	if attempt == nil {
		return
	}
	d.mu.Lock()
	if d.connectAttempt != attempt || d.engine != engine || d.off || attempt.ctx.Err() != nil {
		d.mu.Unlock()
		return
	}
	// WARP still searching, or no network at all (a Wi-Fi to mobile data
	// switch): the window bounds those, not the retry count.
	if code != proxy.FailureWarp && code != proxy.FailureNoNetwork {
		attempt.failures++
	}
	done := lasting || attempt.failures >= connectWakeLimit
	d.mu.Unlock()
	if done {
		d.failConnect(attempt, code)
	}
}

func (d *Daemon) failConnect(attempt *connectAttempt, reason string) {
	warpTransitionMu.Lock()
	d.mu.Lock()
	if d.connectAttempt != attempt || d.off {
		d.mu.Unlock()
		warpTransitionMu.Unlock()
		return
	}
	d.endConnectLocked()
	d.connectFailure, d.off = reason, true
	d.mu.Unlock()
	warpTransitionMu.Unlock()
	logx.Warn("connection attempts ended; the proxy is off again reason=%s", reason)
	d.idleWarp() // as setOn(false) does: an engine with no tunnel stops, not searches on
	d.RequestRestart()
}

// RetryNow drops the waits that failures left before the next attempt, for
// a user who is looking (the app came to the front): the next connection
// tries at once. Failures that retrying cannot fix (a spent quota, an
// account that must sign in again) keep theirs.
func (d *Daemon) RetryNow() {
	engine := d.currentEngine()
	if engine == nil {
		return
	}
	engine.retryNow()
	if controller := engine.currentController(); controller != nil {
		controller.RetryNow()
	}
}
