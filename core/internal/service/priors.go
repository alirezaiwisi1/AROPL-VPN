package service

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/controlplane"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/securefile"
	"github.com/armanlife/arman-vpn-client/core/internal/smartroute"
	"github.com/armanlife/arman-vpn-client/core/internal/tlsdecoy"
)

// The optional signed priors: a small file on GitHub that can carry other
// users' ladder knowledge (docs/smart-route/SPEC.md §7). Missing, stale or
// wrong, the app behaves as without it.
const (
	priorsFileName   = "priors.json"
	priorsFetchEvery = 24 * time.Hour
	priorsTimeout    = 10 * time.Second
)

// priorsCache is the file and when it came.
type priorsCache struct {
	Fetched time.Time       `json:"fetched"`
	Data    json.RawMessage `json:"data"`
}

func (d *Daemon) priorsPath() string { return filepath.Join(d.paths.Dir, priorsFileName) }

// loadPriors applies the cache at start, without a request: offline start is
// today's start.
func (d *Daemon) loadPriors() {
	cache, err := os.ReadFile(d.priorsPath())
	if err != nil {
		return
	}
	var c priorsCache
	if err := json.Unmarshal(cache, &c); err != nil || len(c.Data) == 0 {
		logx.Warn("smart route: the priors cache is unreadable path=%s", d.priorsPath())
		return
	}
	d.applyPriors(c.Data, "cache")
}

// runPriors fetches the file when the setting is on and the cache is older
// than a day. It never waits for the proxy: the control plane's own
// transport decides how it goes. ctx ends with the service, and the caller
// waits for this to return, so a shutdown leaves no request behind.
func (d *Daemon) runPriors(ctx context.Context) {
	if !d.config().Network.SmartRoutePriors {
		return
	}
	if fetched, ok := d.priorsFetched(); ok && time.Since(fetched) < priorsFetchEvery {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, priorsTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, smartroute.PriorsURL, nil)
	if err != nil {
		return
	}
	resp, err := controlplane.Do(req)
	if err != nil {
		logx.Debug("smart route: priors not fetched err=%s", logx.Err(err))
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		logx.Debug("smart route: priors answered %s", resp.Status)
		return
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, smartroute.PriorsMaxBytes+1))
	if err != nil || len(data) > smartroute.PriorsMaxBytes {
		logx.Warn("smart route: priors too large or cut short; the built-in table stays")
		return
	}
	if !d.applyPriors(data, "fetch") {
		return
	}
	cache, err := json.Marshal(priorsCache{Fetched: time.Now(), Data: data})
	if err != nil {
		return
	}
	if err := securefile.WritePrivate(d.priorsPath(), cache); err != nil {
		logx.Warn("smart route: writing the priors cache failed err=%s", logx.Err(err))
	}
}

// priorsFetched is when the cache was written.
func (d *Daemon) priorsFetched() (time.Time, bool) {
	data, err := os.ReadFile(d.priorsPath())
	if err != nil {
		return time.Time{}, false
	}
	var c priorsCache
	if err := json.Unmarshal(data, &c); err != nil {
		return time.Time{}, false
	}
	return c.Fetched, true
}

// applyPriors checks the file and uses it; a bad file is one log line, and
// the built-in table stays. It reports whether the file was used.
func (d *Daemon) applyPriors(data []byte, source string) bool {
	p, err := smartroute.ApplyPriors(data, time.Now())
	if err != nil {
		logx.Warn("smart route: priors ignored source=%s err=%s", source, logx.Err(err))
		return false
	}
	if len(p.Names) > 0 {
		cfg := tlsdecoy.Current()
		cfg.Names = p.Names
		tlsdecoy.Set(cfg)
	}
	logx.Info("smart route: priors in use source=%s ladders=%d names=%d", source, len(p.Rungs), len(p.Names))
	return true
}
