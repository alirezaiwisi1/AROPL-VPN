package proxy

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// exitGateTimeout bounds each connection's exit IP check.
const exitGateTimeout = 10 * time.Second

// exitGateRetries space the checks again after one that could not ask every
// connection (a weak link, where spreading helps most); different IPs are
// not asked again. Tests shorten them.
var exitGateRetries = []time.Duration{time.Minute, 5 * time.Minute}

// checkExits asks each connection of the pool, through that connection,
// for its public IPv4 address (the exit check's services), and lets
// openTunnel spread a client's tunnels over the connections only when every
// one answered with the same address: a site never sees one user come from
// two IPs. A failed check keeps one connection per client, as before.
func (p *proxySessionPool) checkExits() {
	for try := 0; ; try++ {
		retry, gen := p.checkExitsOnce()
		if !retry || try == len(exitGateRetries) || !p.waitOrClosed(exitGateRetries[try]) {
			return
		}
		p.mu.Lock()
		replaced := p.gateGen != gen
		p.mu.Unlock()
		if replaced {
			return // a new connection's own check took over
		}
	}
}

// checkExitsOnce reports whether a connection could not be asked, and the
// check's generation.
func (p *proxySessionPool) checkExitsOnce() (bool, uint64) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return false, 0
	}
	p.gateGen++
	gen := p.gateGen
	p.mu.Unlock()

	n := len(p.sessions)
	ips, errs := make([]string, n), make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := askFamily(slotOpener{p, i}, exitCheckIPv4URLs, false, exitGateTimeout)
			ips[i], errs[i] = r.IPv4, err
		}()
	}
	wg.Wait()

	same, failed := true, false
	for i := range n {
		same = same && errs[i] == nil && ips[i] == ips[0]
		failed = failed || errs[i] != nil
	}
	p.mu.Lock()
	stale := p.closed || p.gateGen != gen
	if !stale {
		p.spread.Store(same)
	}
	p.mu.Unlock()
	if stale {
		return false, gen // closed, or a connection changed meanwhile: its own check decides
	}

	var verdict strings.Builder
	for i := range n {
		if errs[i] != nil {
			logx.Warn("upstream exit check conn=%d failed err=%s", i+1, logx.Err(errs[i]))
			ips[i] = "-"
		} else {
			logx.Info("upstream exit check conn=%d ip=%s", i+1, ips[i])
		}
		fmt.Fprintf(&verdict, "conn=%d ip=%s ", i+1, ips[i])
	}
	spread := "off"
	if same {
		spread = "on"
	}
	logx.Info("upstream exit check: %ssame=%t spread=%s", verdict.String(), same, spread)
	return failed, gen
}

// slotOpener opens tunnels on one connection of the pool only.
type slotOpener struct {
	p *proxySessionPool
	i int
}

func (s slotOpener) OpenTunnel(authority string) (net.Conn, error) {
	pooled := s.p.slot(s.i)
	if pooled == nil {
		return nil, ErrNoUsableSession
	}
	session, ok := pooled.acquire()
	if !ok {
		return nil, ErrNoUsableSession
	}
	conn, err := session.OpenTunnel(authority)
	if err != nil {
		pooled.release()
		return nil, err
	}
	return &pooledTunnelConn{Conn: conn, release: pooled.release}, nil
}
