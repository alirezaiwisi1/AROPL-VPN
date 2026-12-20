package smartroute

import (
	"errors"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// State is the supervisor's state (docs/smart-route/SPEC.md §5.4).
type State string

const (
	StateOff       State = "off"
	StateProbing   State = "probing"
	StateConnected State = "connected"
	StateSwitching State = "switching"
	StateFailed    State = "failed"
)

// SaveEvery is how often the memory is written at most.
const SaveEvery = time.Minute

// ErrDisabled means Smart Route is off: the engine's own path decides.
var ErrDisabled = errors.New("smart route is off")

// Status is the object GET /api/status carries (SPEC §8.4).
type Status struct {
	Enabled   bool   `json:"enabled"`
	State     string `json:"state"`
	Candidate string `json:"candidate"`
	Transport string `json:"transport"`
	Technique string `json:"technique"`
	Why       string `json:"why"`
	Since     string `json:"since"`
	RetryIn   int    `json:"retry_in"`
	FakeSNI   string `json:"fake_sni,omitempty"`
}

// Supervisor owns one decision: which candidate carries the traffic now.
// It keeps the memory and the ladder order; it starts no engine and opens
// no socket.
type Supervisor struct {
	mu      sync.Mutex
	enabled bool
	mem     *Memory
	path    string
	clock   Clock
	key     string
	state   State
	current Candidate
	why     string
	since   time.Time
	savedAt time.Time
	// retryAt is when the ladder may be tried again after every candidate
	// failed; backoff doubles from LadderRetry to LadderRetryMax.
	retryAt time.Time
	backoff time.Duration
	// switches are the switch times inside the anti-flap window
	// (failover.go).
	switches []time.Time
}

// NewSupervisor makes a supervisor backed by the memory at path.
func NewSupervisor(path string, enabled bool, clk Clock) *Supervisor {
	if clk == nil {
		clk = RealClock
	}
	return &Supervisor{enabled: enabled, mem: LoadMemory(path), path: path, clock: clk, state: StateOff}
}

// Enabled reports whether Smart Route may choose.
func (s *Supervisor) Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled
}

// SetEnabled turns the supervisor on or off; off leaves the current path.
func (s *Supervisor) SetEnabled(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enabled == on {
		return
	}
	s.enabled = on
	if on {
		s.state = StateProbing
	} else {
		s.state, s.current = StateOff, Candidate{}
	}
}

// Memory returns the memory in force.
func (s *Supervisor) Memory() *Memory {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mem
}

// Choose returns the candidate to try for a key: the remembered winner when
// it is trusted, else the ladder's first candidate.
func (s *Supervisor) Choose(key string) (Candidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled {
		return Candidate{}, ErrDisabled
	}
	now := s.clock.Now()
	if !s.retryAt.IsZero() && now.Before(s.retryAt) {
		return Candidate{}, ErrNoRoute
	}
	cands := s.mem.Ordered(key, now)
	if len(cands) == 0 {
		s.state = StateFailed
		return Candidate{}, ErrNoRoute
	}
	s.key = key
	// A candidate that just failed is skipped: the engine's next wake tries
	// the one after it.
	for _, c := range cands {
		if recentlyFailed(s.mem.Entry(key, c.ID), now) {
			continue
		}
		if c.ID == s.mem.WinnerID(key) && s.mem.WinnerTrusted(key, now) {
			s.why = "remembered winner"
		} else {
			s.why = Why(key)
		}
		s.state = StateProbing
		s.current, s.since = c, now
		return c, nil
	}
	s.state = StateFailed
	s.retryAt = now.Add(s.retryDelayLocked())
	return Candidate{}, ErrNoRoute
}

// Report records what a wake did with a candidate: a success makes it the
// winner; a failure marks the path failed for the next choose.
func (s *Supervisor) Report(key string, c Candidate, ok bool, latency time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	s.mem.Record(key, c.ID, ok, latency, now)
	if ok {
		s.state = StateConnected
		s.current, s.why, s.since = c, Why(key), now
		s.retryAt, s.backoff = time.Time{}, 0
	} else {
		s.state = StateSwitching
		logx.Info("smart route: %s failed on %s", c.ID, key)
	}
	s.saveLocked(now)
}

// RetryIn is how long a failed ladder waits; the failover state machine
// sets it (failover.go).
func (s *Supervisor) RetryIn() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retryInLocked()
}

// Status is the supervisor's state for the app.
func (s *Supervisor) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Enabled: s.enabled, State: string(s.state)}
	if !s.since.IsZero() {
		st.Since = s.since.Format(time.RFC3339)
	}
	if s.current.ID != "" {
		st.Candidate = s.current.ID
		st.Transport = s.current.TransportName()
		st.Technique = s.current.TechniqueName()
		st.Why = s.why
		st.FakeSNI = s.mem.FakeSNI(s.key, s.current.ID)
	}
	if s.state == StateFailed {
		st.RetryIn = s.retryInLocked()
	}
	return st
}

// saveLocked writes the memory at most once a minute.
func (s *Supervisor) saveLocked(now time.Time) {
	if !s.savedAt.IsZero() && now.Sub(s.savedAt) < SaveEvery {
		return
	}
	if err := s.mem.Save(s.path); err != nil {
		logx.Warn("smart route: writing the memory failed path=%s err=%s", s.path, logx.Err(err))
		return
	}
	s.savedAt = now
}
