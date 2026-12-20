package smartroute

import (
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// The failover's rules (docs/smart-route/SPEC.md §5.3).
const (
	// MinDwell is the time after a switch before another one.
	MinDwell = 60 * time.Second
	// MaxSwitches is the switch budget inside SwitchWindow.
	MaxSwitches = 3
	// SwitchWindow is the anti-flap window.
	SwitchWindow = 10 * time.Minute
	// SwitchHysteresis is how much better a latency must be to switch for
	// speed.
	SwitchHysteresis = 0.30
	// LadderRetry is the first wait after every candidate failed.
	LadderRetry = 30 * time.Second
	// LadderRetryMax is the longest wait.
	LadderRetryMax = 5 * time.Minute
	// DecoySlow is a latency above which another candidate may be tried
	// for speed alone.
	DecoySlow = 1500 * time.Millisecond
	// failBackoff is how long a candidate that just failed is skipped: the
	// longest ladder wait, so the backoff is not cut short.
	failBackoff = LadderRetryMax
)

// Next returns the candidate after c for a key: the next in the memory's
// order. It applies the anti-flap rules: the dwell time after a switch, and
// the budget (past it the current candidate stays, with one log line).
func (s *Supervisor) Next(key string, c Candidate) (Candidate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	if !s.maySwitchLocked(now) {
		return Candidate{}, false
	}
	cands := s.mem.Ordered(key, now)
	for i := range cands {
		if cands[i].ID != c.ID {
			continue
		}
		if i+1 < len(cands) {
			s.recordSwitch(now)
			s.state = StateSwitching
			return cands[i+1], true
		}
		return Candidate{}, false
	}
	if len(cands) > 0 && cands[0].ID != c.ID {
		s.recordSwitch(now)
		s.state = StateSwitching
		return cands[0], true
	}
	return Candidate{}, false
}

// Failed marks the ladder failed for now: the next Choose waits the backoff
// (30 s, doubling to 5 min).
func (s *Supervisor) Failed() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	s.state = StateFailed
	s.retryAt = now.Add(s.retryDelayLocked())
}

// Ready reports that the backoff is over, or is zero.
func (s *Supervisor) Ready() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retryAt.IsZero() || !s.clock.Now().Before(s.retryAt)
}

// Faster is the switch-for-speed rule: the new candidate must be 30 %
// better, or the old one slower than DecoySlow.
func Faster(old, next time.Duration) bool {
	if old <= 0 || next <= 0 {
		return false
	}
	if old > DecoySlow {
		return true
	}
	return float64(next) <= float64(old)*(1-SwitchHysteresis)
}

// recordSwitch counts a switch in the anti-flap window.
func (s *Supervisor) recordSwitch(now time.Time) {
	s.switches = append(s.switches, now)
	keep := s.switches[:0]
	for _, t := range s.switches {
		if now.Sub(t) < SwitchWindow {
			keep = append(keep, t)
		}
	}
	s.switches = keep
}

// maySwitchLocked is the dwell time and the budget.
func (s *Supervisor) maySwitchLocked(now time.Time) bool {
	if len(s.switches) > 0 && now.Sub(s.switches[len(s.switches)-1]) < MinDwell {
		return false
	}
	if len(s.switches) >= MaxSwitches {
		logx.Warn("smart route: flapping, staying")
		return false
	}
	return true
}

// retryDelayLocked doubles from LadderRetry to LadderRetryMax.
func (s *Supervisor) retryDelayLocked() time.Duration {
	if s.backoff == 0 {
		s.backoff = LadderRetry
	} else {
		s.backoff = min(2*s.backoff, LadderRetryMax)
	}
	return s.backoff
}

// retryInLocked is how long a failed ladder still waits, in seconds.
func (s *Supervisor) retryInLocked() int {
	if s.retryAt.IsZero() {
		return 0
	}
	d := s.retryAt.Sub(s.clock.Now())
	if d <= 0 {
		return 0
	}
	return int(d.Round(time.Second) / time.Second)
}

// recentlyFailed reports whether the entry failed more recently than it
// succeeded, inside failBackoff: such a candidate is not tried again yet.
func recentlyFailed(e *Entry, now time.Time) bool {
	if e == nil || e.Fails == 0 || e.LastFail.IsZero() {
		return false
	}
	if now.Sub(e.LastFail) > failBackoff {
		return false
	}
	return e.LastFail.After(e.LastOK)
}
