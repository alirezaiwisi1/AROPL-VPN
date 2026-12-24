// Package tlsdecoy sends a fake TLS ClientHello before the real one, on the
// same TCP connection, so a filter that reads the server name lets the flow
// through while the server still gets the real name: the decoy dies before
// the server (a TTL measured per server), and the kernel's retransmission
// carries the real bytes that were swapped into its place in the socket's
// queue.
//
// The engine (decoy_linux.go, hello.go, hops.go) is ported from PattNG's
// Decoy222 (patterniha/xray-core transport/internet/decoy, MPL-2.0; credit:
// parsa222); see those files' headers and LICENSE-MPL-2.0. This file is the
// app's own switch for it: network.sni_spoof and network.sni_spoof_name.
package tlsdecoy

import (
	"net"
	"strings"
	"sync/atomic"

	"github.com/armanlife/arman-vpn-client/core/internal/hellosplit"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// DefaultName is the fake server name when none is set: one the filters
// this is for let through, and not Mozilla's own.
const DefaultName = "chatgpt.com"

// Config is network.sni_spoof as the layer takes it.
type Config struct {
	On bool
	// Name is the fake server name; empty is DefaultName.
	Name string
	// TTL, from 1 to 255, sends every decoy with that TTL instead of one
	// measured per server (0).
	TTL int
	// Control sets up the layer's own sockets (the hop probes) as the
	// traffic's are set up: a desktop TUN's physical interface
	// (egress.Control), or the probes would measure the TUN. Android's app is
	// outside its own VPN already.
	Control Controller
}

var configured atomic.Pointer[Config]

// Set installs cfg for the connections opened from now on.
func Set(cfg Config) {
	cfg.Name = strings.ToLower(strings.TrimSpace(cfg.Name))
	if !ValidName(cfg.Name) {
		cfg.Name = DefaultName
	}
	configured.Store(&cfg)
}

// On reports whether a decoy goes out on the connections opened from now on.
func On() bool {
	cfg := configured.Load()
	return cfg != nil && cfg.On && available
}

// Available reports whether this platform can send a decoy (Linux, and
// Android with it).
func Available() bool { return available }

func fallbackSplit() string {
	mode := hellosplit.Mode()
	if mode == hellosplit.Auto || mode == hellosplit.Off {
		return hellosplit.Record
	}
	return mode
}

// Wrap returns c wrapped so its first write, the ClientHello for name, goes
// out after a decoy; nil when the layer is off, the platform cannot, name is
// an IP (TLS sends no server name for one), or c is not a TCP socket the
// swap can work on. A nil answer leaves c to the caller as it was.
func Wrap(c net.Conn, name string) net.Conn {
	cfg := configured.Load()
	if cfg == nil || !cfg.On || !available || c == nil || !ValidName(name) {
		return nil
	}
	local := c.LocalAddr()
	if local != nil {
		network := local.String()
		if a, ok := local.(*net.TCPAddr); ok {
			network = a.IP.String()
		}
		if blocked, resumed := ttls.networkBlocked(network); resumed {
			logx.Info("SNI spoof: hello split cooldown ended on network %s, resuming decoys", network)
		} else if blocked {
			return hellosplit.WrapMode(c, fallbackSplit())
		}
	}
	opt := &decoyOption{method: decoySNI, decoy: cfg.Name, mode: dropAuto}
	if cfg.TTL >= 1 && cfg.TTL <= 255 {
		opt.mode, opt.ttl = dropTTL, cfg.TTL
	}
	if cfg.Control != nil {
		opt.controllers = []Controller{cfg.Control}
	}
	wrapped, err := newDecoyConn(c, opt)
	if err != nil {
		logx.Debug("SNI spoof: not used for %s: %s", c.RemoteAddr(), logx.Err(err))
		return nil
	}
	return wrapped
}
