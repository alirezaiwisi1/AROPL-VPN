package service

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/netstate"
	"github.com/armanlife/arman-vpn-client/core/internal/securefile"
	"github.com/armanlife/arman-vpn-client/core/internal/tlsdecoy"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// The home panel's choices, each the settings that already decide how the
// connection goes: methods are the ways (one at a time), routeOptions the
// switches in the box under the panel (what goes through WARP, on which
// protocol, how Mozilla is reached directly). These two lists are the only
// place a choice is named: the status lists what this build offers
// (StatusView.Methods, MethodOptions) and the app draws what it is given,
// so a choice added here appears in the panel by itself.
const (
	methodMozilla  = "mozilla"   // Mozilla directly (the box adds WARP)
	methodWarpOnly = "warp-only" // WARP alone over MASQUE, never Mozilla
	methodWGOnly   = "wg-only"   // WARP alone over WireGuard, never Mozilla

	optionWarpChain    = "warp-chain"    // Mozilla through WARP from the start
	optionWarpFallback = "warp-fallback" // Mozilla through WARP when it does not answer
	optionWG           = "wg"            // WARP over WireGuard, not MASQUE
	optionGool         = "gool"          // WARP's exit through a second hop
	optionH3           = "h3"            // Mozilla over HTTP/3
	optionSNI          = "sni"           // Mozilla with SNI spoofing
)

type routeMethod struct {
	id        string
	available func() bool // nil: always
	// alone: never Mozilla, so the traffic leaves where WARP does; the
	// app asks before a pick by hand.
	alone bool
	is    func(config.Network) bool
	set   func(*config.Config)
}

type routeOption struct {
	id      string
	methods []string // the methods it goes with
	// needs: shown only while one of these is on, of those that go with
	// the method (none go with it: no condition).
	needs []string
	// excludes are turned off when this one turns on: they do not go
	// together.
	excludes  []string
	available func() bool // nil: always
	// warp: does nothing while an upstream proxy is in use (warpWanted).
	warp bool
	on   func(config.Config) bool
	set  func(*config.Config, bool)
}

// methods are the panel's ways, in its order.
var methods = []routeMethod{
	{
		id:  methodMozilla,
		is:  func(n config.Network) bool { return !n.WarpOnly },
		set: func(c *config.Config) { c.Network.WarpOnly = false },
	},
	{
		id:        methodWarpOnly,
		available: warp.Available,
		alone:     true,
		is:        func(n config.Network) bool { return n.WarpOnly && n.WarpProtocol != config.WarpProtocolWG },
		set:       func(c *config.Config) { c.Network.WarpOnly, c.Network.WarpProtocol = true, "" },
	},
	{
		id:        methodWGOnly,
		available: warp.Available,
		alone:     true,
		is:        func(n config.Network) bool { return n.WarpOnly && n.WarpProtocol == config.WarpProtocolWG },
		set: func(c *config.Config) {
			// Gool's outer hop is MASQUE: not with WireGuard.
			c.Network.WarpOnly, c.Network.WarpProtocol, c.Network.WarpGool = true, config.WarpProtocolWG, false
		},
	},
}

// routeOptions are the box's switches, in its order.
var routeOptions = []routeOption{
	{
		id:        optionWarpChain,
		methods:   []string{methodMozilla},
		excludes:  []string{optionWarpFallback, optionH3, optionSNI},
		available: warp.Available,
		warp:      true,
		on:        func(c config.Config) bool { return c.Network.WarpEnabled && c.Network.WarpAlways },
		set: func(c *config.Config, on bool) {
			n := &c.Network
			n.WarpEnabled, n.WarpAlways = on, on
			if on {
				// WARP's gateways directly, Mozilla through WARP.
				n.WarpPath = config.WarpPathDirect
			}
		},
	},
	{
		id:        optionWarpFallback,
		methods:   []string{methodMozilla},
		excludes:  []string{optionWarpChain},
		available: warp.Available,
		warp:      true,
		on:        func(c config.Config) bool { return c.Network.WarpEnabled && !c.Network.WarpAlways },
		set:       func(c *config.Config, on bool) { c.Network.WarpEnabled, c.Network.WarpAlways = on, false },
	},
	{
		id:        optionWG,
		methods:   []string{methodMozilla},
		needs:     []string{optionWarpChain, optionWarpFallback},
		excludes:  []string{optionGool},
		available: warp.Available,
		warp:      true,
		on:        func(c config.Config) bool { return c.Network.WarpProtocol == config.WarpProtocolWG },
		set: func(c *config.Config, on bool) {
			c.Network.WarpProtocol = ""
			if on {
				c.Network.WarpProtocol = config.WarpProtocolWG
			}
		},
	},
	{
		id:        optionGool,
		methods:   []string{methodMozilla, methodWarpOnly},
		needs:     []string{optionWarpChain, optionWarpFallback},
		excludes:  []string{optionWG},
		available: warp.Available,
		warp:      true,
		on:        func(c config.Config) bool { return c.Network.WarpGool },
		set:       func(c *config.Config, on bool) { c.Network.WarpGool = on },
	},
	{
		id:       optionH3,
		methods:  []string{methodMozilla},
		excludes: []string{optionSNI, optionWarpChain},
		on:       func(c config.Config) bool { return c.Proxy.Transport == "h3" },
		set: func(c *config.Config, on bool) {
			if on {
				c.Proxy.Transport = "h3"
			} else if c.Proxy.Transport == "h3" {
				c.Proxy.Transport = "h2"
			}
		},
	},
	{
		// The decoy needs Linux sockets (Android, Linux).
		id:        optionSNI,
		methods:   []string{methodMozilla},
		excludes:  []string{optionH3, optionWarpChain},
		available: tlsdecoy.Available,
		on:        func(c config.Config) bool { return c.Network.SNISpoof },
		set:       func(c *config.Config, on bool) { c.Network.SNISpoof = on },
	},
}

func findMethod(id string) (routeMethod, bool) {
	for _, m := range methods {
		if m.id == id {
			return m, true
		}
	}
	return routeMethod{}, false
}

func findOption(id string) (routeOption, bool) {
	for _, o := range routeOptions {
		if o.id == id {
			return o, true
		}
	}
	return routeOption{}, false
}

func availableNow(f func() bool) bool { return f == nil || f() }

// methodOf is the method cfg is set to.
func methodOf(cfg config.Config) string {
	for _, m := range methods {
		if m.is(cfg.Network) {
			return m.id
		}
	}
	return ""
}

// shownOptions are the options the box shows for cfg's method, in order:
// those that go with it, whose needs are met.
func shownOptions(cfg config.Config) []routeOption {
	method := methodOf(cfg)
	var shown []routeOption
	for _, o := range routeOptions {
		if !slices.Contains(o.methods, method) || !availableNow(o.available) {
			continue
		}
		met, apply := false, false
		for _, id := range o.needs {
			if need, ok := findOption(id); ok && slices.Contains(need.methods, method) {
				apply = true
				met = met || need.on(cfg)
			}
		}
		if !apply || met {
			shown = append(shown, o)
		}
	}
	return shown
}

// routeOf names all cfg's panel and box show: its method, then each shown
// option that is on ("mozilla+warp-chain+wg"). It is what methods.json
// keeps for a network, and what withRoute puts back.
func routeOf(cfg config.Config) string {
	route := methodOf(cfg)
	if route == "" {
		return ""
	}
	for _, o := range shownOptions(cfg) {
		if o.on(cfg) {
			route += "+" + o.id
		}
	}
	return route
}

// withMethod is cfg on method, its options left as they are; false for a
// name that is none.
func withMethod(cfg config.Config, method string) (config.Config, bool) {
	m, ok := findMethod(method)
	if !ok {
		return cfg, false
	}
	m.set(&cfg)
	return cfg, true
}

// withOption is cfg with option turned on or off, the ones it does not go
// with turned off first; false for an option the box does not show now.
func withOption(cfg config.Config, option string, on bool) (config.Config, bool) {
	o, ok := findOption(option)
	if !ok || !slices.ContainsFunc(shownOptions(cfg), func(s routeOption) bool { return s.id == option }) {
		return cfg, false
	}
	if on {
		for _, id := range o.excludes {
			if x, ok := findOption(id); ok && x.on(cfg) {
				x.set(&cfg, false)
			}
		}
	}
	o.set(&cfg, on)
	return cfg, true
}

// withRoute is cfg set to route (routeOf), every shown option not in it
// turned off; false when route is not one cfg can be set to.
func withRoute(cfg config.Config, route string) (config.Config, bool) {
	parts := strings.Split(route, "+")
	next, ok := withMethod(cfg, parts[0])
	if !ok {
		return cfg, false
	}
	for _, o := range shownOptions(next) {
		if o.on(next) && !slices.Contains(parts[1:], o.id) {
			next, _ = withOption(next, o.id, false)
		}
	}
	for _, id := range parts[1:] {
		if next, ok = withOption(next, id, true); !ok {
			return cfg, false
		}
	}
	if routeOf(next) != route {
		return cfg, false
	}
	return next, true
}

// methodChoice is one of the panel's ways or the box's switches, as the
// status gives it.
type methodChoice struct {
	ID string `json:"id"`
	On bool   `json:"on,omitempty"`
	// Alone: a way that never reaches Mozilla (routeMethod.alone).
	Alone bool `json:"alone,omitempty"`
	// Idle: saved but doing nothing now (WARP while an upstream proxy is
	// in use).
	Idle bool `json:"idle,omitempty"`
}

// methodChoices are the panel's ways this build has and the box's
// switches for cfg's method.
func methodChoices(cfg config.Config) (ways, options []methodChoice) {
	method := methodOf(cfg)
	for _, m := range methods {
		if availableNow(m.available) {
			ways = append(ways, methodChoice{ID: m.id, On: m.id == method, Alone: m.alone})
		}
	}
	proxied := cfg.Network.UpstreamProxyInUse() != ""
	for _, o := range shownOptions(cfg) {
		options = append(options, methodChoice{ID: o.id, On: o.on(cfg), Idle: o.warp && proxied})
	}
	return ways, options
}

// methodNetwork names the network for the methods that worked on it: what
// the phone reports of it (its kind, and a mobile network's operator), or
// this computer's interfaces and gateways; "" when neither is known.
func methodNetwork() string {
	if id := netstate.Identity(); id != "" {
		return id
	}
	if name, ok := netstate.Current(); ok {
		return name
	}
	return ""
}

// methodsFileName keeps, by network, the method that last connected there.
const methodsFileName = "methods.json"

// maxMethodNetworks bounds methods.json: a computer's network name changes
// with its addresses.
const maxMethodNetworks = 32

type methodSeen struct {
	Method string    `json:"method"`
	At     time.Time `json:"at"`
}

// methodMemory is methods.json, read once per path: the status asks for
// it each second or so.
var methodMemory struct {
	mu   sync.Mutex
	path string
	seen map[string]methodSeen
}

// methodsAt is methods.json at path; held under methodMemory.mu.
func methodsAt(path string) map[string]methodSeen {
	if methodMemory.path != path || methodMemory.seen == nil {
		seen := map[string]methodSeen{}
		if raw, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(raw, &seen)
		}
		methodMemory.path, methodMemory.seen = path, seen
	}
	return methodMemory.seen
}

// workedMethod is the method that last connected on network; "" for none.
func workedMethod(path, network string) string {
	if network == "" {
		return ""
	}
	methodMemory.mu.Lock()
	defer methodMemory.mu.Unlock()
	return methodsAt(path)[network].Method
}

// noteMethod keeps method as the one that connected on network now.
func noteMethod(path, network, method string) {
	if network == "" || method == "" {
		return
	}
	methodMemory.mu.Lock()
	defer methodMemory.mu.Unlock()
	seen := methodsAt(path)
	if seen[network].Method == method {
		return // a test passes every few minutes: no write for each
	}
	seen[network] = methodSeen{Method: method, At: time.Now()}
	for len(seen) > maxMethodNetworks {
		oldest := ""
		for k, v := range seen {
			if oldest == "" || v.At.Before(seen[oldest].At) {
				oldest = k
			}
		}
		delete(seen, oldest)
	}
	raw, err := json.Marshal(seen)
	if err == nil {
		err = securefile.WritePrivate(path, raw)
	}
	if err != nil {
		logx.Debug("keeping the method that connected failed path=%s err=%s", path, logx.Err(err))
	}
}

// handleMethod sets what the home panel picked, saved and applied as a
// settings save is: {"method": "wg-only"} a way, its options left as they
// are; {"method": "mozilla+warp-chain+wg"} a whole route (routeOf), as
// the network's remembered one is put back; {"option": "wg", "on": true}
// one of the box's switches, for the way the settings are on.
func (s *dashboardServer) handleMethod(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Method string `json:"method"`
		Option string `json:"option"`
		On     bool   `json:"on"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	cfg := s.d.config()
	var next config.Config
	ok := false
	what := in.Method
	switch {
	case in.Option != "" && in.Method == "":
		next, ok = withOption(cfg, in.Option, in.On)
		what = fmt.Sprintf("%s+%s on=%t", methodOf(cfg), in.Option, in.On)
	case in.Option == "" && strings.Contains(in.Method, "+"):
		next, ok = withRoute(cfg, in.Method)
	case in.Option == "":
		next, ok = withMethod(cfg, in.Method)
	}
	if !ok {
		writeError(w, http.StatusBadRequest, "unknown method or option: "+in.Method+in.Option)
		return
	}
	if m, _ := findMethod(methodOf(next)); !availableNow(m.available) {
		writeError(w, http.StatusConflict, "the WARP engine is not part of this build")
		return
	}
	change, err := s.d.updateSettings(next, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	logx.Info("connection method set to %s", what)
	writeJSON(w, http.StatusOK, map[string]bool{"saved": true, "proxy_restarted": change.restartEngine})
}
