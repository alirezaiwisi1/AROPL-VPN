package proxy

import (
	"sort"
	"strconv"
	"sync"
	"time"
)

// sessionLivesWindow is how many ended upstream sessions the figures cover:
// fixed, so the record never grows with uptime.
const sessionLivesWindow = 50

// SessionStats are the lifetimes of the upstream sessions that ended
// recently (the last sessionLivesWindow). A network that keeps cutting
// them shows as a short median and p90 in one place, instead of a loss
// line per connection that has to be read one by one.
type SessionStats struct {
	Count int   `json:"count"`
	MinMS int64 `json:"min_ms"`
	MedMS int64 `json:"median_ms"`
	P90MS int64 `json:"p90_ms"`
	AvgMS int64 `json:"avg_ms"`
}

// livesRing is a fixed-size record of the last session lifetimes, oldest
// overwritten first.
type livesRing struct {
	mu   sync.Mutex
	ring [sessionLivesWindow]time.Duration
	next int
	n    int
}

func (r *livesRing) note(d time.Duration) {
	if d <= 0 {
		return
	}
	r.mu.Lock()
	r.ring[r.next] = d
	r.next = (r.next + 1) % sessionLivesWindow
	if r.n < sessionLivesWindow {
		r.n++
	}
	r.mu.Unlock()
}

// stats returns the figures for the sessions recorded so far, or nil
// before any ended.
func (r *livesRing) stats() *SessionStats {
	r.mu.Lock()
	n := r.n
	lives := make([]time.Duration, n)
	copy(lives, r.ring[:n])
	r.mu.Unlock()
	if n == 0 {
		return nil
	}
	sort.Slice(lives, func(i, j int) bool { return lives[i] < lives[j] })
	var total time.Duration
	for _, d := range lives {
		total += d
	}
	// Nearest-rank p90: the element at 90% of the way through the sorted
	// window, so 50 sessions give the fifth from the end.
	p90 := lives[n-1-n/10]
	return &SessionStats{
		Count: n,
		MinMS: lives[0].Milliseconds(),
		MedMS: lives[n/2].Milliseconds(),
		P90MS: p90.Milliseconds(),
		AvgMS: (total / time.Duration(n)).Milliseconds(),
	}
}

// sessionLives is the process's record, across controllers: a network that
// cuts sessions does so for every server it is asked for.
var sessionLives livesRing

// noteSessionLife records that an upstream session lived d (open to close).
func noteSessionLife(d time.Duration) { sessionLives.note(d) }

// SessionStatsNow returns the figures for the sessions recorded so far, or
// nil before any ended.
func SessionStatsNow() *SessionStats { return sessionLives.stats() }

// sessionStatsLine is the figures for a log line: lives=.. min=.. median=..
// p90=.. avg=.., the durations rounded to the second.
func sessionStatsLine() string {
	s := SessionStatsNow()
	if s == nil {
		return "lives=none"
	}
	return "lives=" + strconv.Itoa(s.Count) +
		" min=" + (time.Duration(s.MinMS) * time.Millisecond).Round(time.Second).String() +
		" median=" + (time.Duration(s.MedMS) * time.Millisecond).Round(time.Second).String() +
		" p90=" + (time.Duration(s.P90MS) * time.Millisecond).Round(time.Second).String() +
		" avg=" + (time.Duration(s.AvgMS) * time.Millisecond).Round(time.Second).String()
}
