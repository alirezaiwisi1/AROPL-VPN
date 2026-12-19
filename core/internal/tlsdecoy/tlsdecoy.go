// Copyright (c) 2026 parsa222 and the PattNG contributors.
// Ported from patterniha/xray-core transport/internet/decoy (MPL-2.0),
// commit 5db20fafccfbe98c9209d330e64dbdefe3983c35.
// This file is distributed under the Mozilla Public License 2.0; see
// LICENSE-MPL-2.0 in this folder. Source: https://github.com/patterniha/xray-core
// Changes: the dialMode option string is replaced by Config (the Xray
// config tree is not ported), and the option is chosen per dial here.

// Package tlsdecoy sends a fake TLS ClientHello before the real one, on the
// same TCP connection, so a filter that reads the server name allows the
// flow and the server still gets the real name: the decoy dies before the
// server (a low TTL, or IPv4 options), and the retransmission carries the
// bytes that took its place in the socket's queue. That swap in place is the
// "zero copy" of the source: the decoy is a memory region the queued packets
// reference, and the real bytes are written over it.
//
// Ported from PattNG's Decoy222 (patterniha/xray-core
// transport/internet/decoy), MPL-2.0; see the file headers and
// LICENSE-MPL-2.0. Credit: parsa222.
package tlsdecoy

import (
	"net"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// Mode is network.sni_spoof.
type Mode string

const (
	// ModeOff sends no decoy.
	ModeOff Mode = "off"
	// ModeAuto lets Smart Route decide per candidate (the default): on its
	// own the layer sends nothing, because Auto is a decision Smart Route
	// makes, and the layer has no opinion of its own.
	ModeAuto Mode = "auto"
	// ModeOn sends a decoy on every TCP/TLS dial.
	ModeOn Mode = "on"
)

// Config is what the layer needs; all of it comes from config.json.
type Config struct {
	Mode     Mode
	Names    []string // fake SNIs, tried in order, rotated per dial
	Method   string   // "hellostart" (default) | "clienthello" | "fullhello" | "hostname"
	Drop     string   // "auto" (default) | "ipopt" | a decimal TTL "1".."255"
	Strict   bool     // false: send unchanged when the decoy cannot go
	MaxNames int      // 3
	// Control sets up the layer's own sockets (the hop probes) as its dialer
	// sets up the traffic's: Android's VpnService.protect, a desktop TUN's
	// physical interface (egress.Control). Nil when the process does not
	// need it. Not a config.json field.
	Control Controller
}

// DefaultNames are the names the built-in list uses, in order. A name must
// be one the network lets through and that is not the target's own: the
// decoy never reaches the server, but the filter must see a name it accepts.
var DefaultNames = []string{"chatgpt.com", "www.chess.com"}

// MaxNames is how many fake names the layer keeps.
const MaxNames = 3

// ValidMethod reports whether m is a name for the decoy method (empty:
// hellostart).
func ValidMethod(m string) bool {
	switch m {
	case "", "hellostart", "clienthello", "fullhello", "hostname":
		return true
	}
	return false
}

// configured is the config in force; nil means ModeAuto with DefaultNames.
var configured atomic.Pointer[Config]

// dials counts the dials wrapped, so the fake names are taken in turn (a
// counter, not randomness, so a test is repeatable).
var dials atomic.Uint64

// autoOn is Smart Route's decision for ModeAuto: the layer sends a decoy
// only when it is set (SmartRoute.autoDecoy).
var autoOn atomic.Bool

// Set installs the config for connections opened from now on.
func Set(cfg Config) {
	if cfg.Mode == "" {
		cfg.Mode = ModeAuto
	}
	if len(cfg.Names) == 0 {
		cfg.Names = append([]string(nil), DefaultNames...)
	}
	if len(cfg.Names) > MaxNames {
		cfg.Names = cfg.Names[:MaxNames]
	}
	cfg.Names = append([]string(nil), cfg.Names...)
	configured.Store(&cfg)
}

// Current returns the config in force.
func Current() Config {
	if p := configured.Load(); p != nil {
		return *p
	}
	return Config{Mode: ModeAuto, Names: append([]string(nil), DefaultNames...), MaxNames: MaxNames}
}

// SetAutoDecoy is Smart Route's say in ModeAuto: whether a decoy is sent on
// the dials it allows.
func SetAutoDecoy(on bool) { autoOn.Store(on) }

// Available reports whether this build and OS can send a decoy (Linux, and
// Android through it).
func Available() bool { return available }

// Wrap returns c wrapped so its first write goes out with a decoy first.
// nil when the layer is off, the platform has no support, or name is an IP
// (TLS sends no server name for one, so there is nothing to hide).
func Wrap(c net.Conn, name string) net.Conn {
	cfg := Current()
	switch cfg.Mode {
	case ModeOn:
	case ModeAuto:
		if !autoOn.Load() {
			return nil
		}
	default:
		return nil
	}
	if !available || c == nil || !ValidName(name) {
		return nil
	}
	names := make([]string, 0, len(cfg.Names))
	for _, n := range cfg.Names {
		if ValidName(n) {
			names = append(names, strings.ToLower(n))
		}
	}
	if len(names) == 0 {
		return nil
	}
	opt := &decoyOption{
		method:       methodOf(cfg.Method),
		decoy:        names[int((dials.Add(1)-1)%uint64(len(names)))],
		mode:         dropModeOf(cfg.Drop),
		strict:       cfg.Strict,
		noopFallback: cfg.Drop == "auto-ipopt",
		controllers:  controllers(cfg.Control),
	}
	if opt.mode == dropTTL {
		ttl, err := strconv.Atoi(cfg.Drop)
		if err != nil || ttl < 1 || ttl > 255 {
			opt.mode = dropAuto
		} else {
			opt.ttl = ttl
		}
	}
	wrapped, err := newDecoyConn(c, opt)
	if err != nil {
		// A connection this build cannot swap on: the ClientHello goes out as
		// it is, unless the user asked for strict.
		if opt.strict {
			_ = c.Close()
		}
		logx.Debug("SNI spoof: not used for %s: %s", c.RemoteAddr(), logx.Err(err))
		return nil
	}
	return wrapped
}

// methodOf maps network.sni_spoof_method to the decoy method.
func methodOf(m string) decoyMethod {
	switch m {
	case "clienthello":
		return decoyHello
	case "fullhello":
		return decoyRecord
	case "hostname":
		return decoyName
	}
	return decoySNI
}

// dropModeOf maps the drop setting: "ipopt", a TTL, or auto.
func dropModeOf(d string) dropMode {
	switch d {
	case "ipopt":
		return dropOptions
	case "":
		return dropAuto
	}
	if _, err := strconv.Atoi(d); err == nil {
		return dropTTL
	}
	return dropAuto
}

func controllers(control Controller) []Controller {
	if control == nil {
		return nil
	}
	return []Controller{control}
}
