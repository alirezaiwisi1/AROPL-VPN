package service

import (
	"encoding/json"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/netstate"
	"github.com/armanlife/arman-vpn-client/core/internal/securefile"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

// The connection methods the app's home panel picks from, each a set of
// the settings that already choose how Mozilla is reached (withMethod):
// Automatic is the defaults (Mozilla over HTTP/2, WARP when it does not
// answer); the Mozilla ones go to Mozilla alone; the WARP ones reach
// Mozilla through WARP from the start, on its MASQUE, WireGuard, or gool.
const (
	methodAuto       = "auto"
	methodH2         = "h2"
	methodH3         = "h3"
	methodSNI        = "sni"
	methodWarpMasque = "warp-masque"
	methodWarpWG     = "warp-wg"
	methodWarpGool   = "warp-gool"
)

// methods are every method, in the panel's order.
var methods = []string{methodAuto, methodH2, methodH3, methodSNI, methodWarpMasque, methodWarpWG, methodWarpGool}

// withMethod is cfg set to method; false for a name that is none. Only the
// settings a method decides change: WARP alone stays as the user set it.
func withMethod(cfg config.Config, method string) (config.Config, bool) {
	n := &cfg.Network
	switch method {
	case methodAuto, methodH2, methodH3, methodSNI:
		cfg.Proxy.Transport = "h2"
		if method == methodH3 {
			cfg.Proxy.Transport = "h3"
		}
		n.SNISpoof = method == methodSNI
		n.WarpEnabled = method == methodAuto
		n.WarpAlways, n.WarpOnly = false, false
		if method == methodAuto {
			n.WarpProtocol, n.WarpGool = "", false
		}
	case methodWarpMasque, methodWarpWG, methodWarpGool:
		// The decoy and HTTP/3 are for a direct connection to Mozilla,
		// which these never make.
		cfg.Proxy.Transport, n.SNISpoof = "h2", false
		n.WarpEnabled, n.WarpAlways, n.WarpPath = true, true, config.WarpPathDirect
		n.WarpProtocol, n.WarpGool = "", method == methodWarpGool
		if method == methodWarpWG {
			n.WarpProtocol = config.WarpProtocolWG
		}
	default:
		return cfg, false
	}
	return cfg, true
}

// methodOf is the method cfg is set to: the one withMethod would leave as
// it is; "" when cfg is set some other way (HTTP/1.1, a Hello split with
// WARP's fallback), so the panel claims none.
func methodOf(cfg config.Config) string {
	for _, m := range methods {
		if set, _ := withMethod(cfg, m); set.Proxy == cfg.Proxy && set.Network == cfg.Network {
			return m
		}
	}
	return ""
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

// handleMethod sets the connection method the home panel picked
// ({"method": "warp-wg"}), saved and applied as a settings save is.
func (s *dashboardServer) handleMethod(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Method string `json:"method"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	next, ok := withMethod(s.d.config(), in.Method)
	if !ok {
		writeError(w, http.StatusBadRequest, "unknown method "+in.Method)
		return
	}
	if next.Network.WarpAlways && !warp.Available() {
		writeError(w, http.StatusConflict, "the WARP engine is not part of this build")
		return
	}
	change, err := s.d.updateSettings(next, nil)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	logx.Info("connection method set to %s", in.Method)
	writeJSON(w, http.StatusOK, map[string]bool{"saved": true, "proxy_restarted": change.restartEngine})
}
