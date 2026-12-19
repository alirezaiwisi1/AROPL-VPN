package smartroute

import (
	"sort"
	"time"
)

// The memory's rules (docs/smart-route/SPEC.md §4.3).
const (
	// WinnerTrust is how long a remembered winner is trusted without a new
	// success: Wins >= 2 and a success younger than this.
	WinnerTrust = 6 * time.Hour
	// EntryTTL is when an entry is forgotten: its last success is older.
	EntryTTL = 7 * 24 * time.Hour
	// WinnerDropFails is how many failures in a row drop a winner.
	WinnerDropFails = 2
	// WinnerDropWindow is the window for the third failure that drops it.
	WinnerDropWindow = 10 * time.Minute
	// ErrEMAA is the weight of a new latency sample (ewma = 0.3).
	EWMAAlpha = 0.3
	// MaxNetworks is how many networks the file keeps.
	MaxNetworks = 40
	// WinnerBonus puts the remembered winner in front of the ladder.
	WinnerBonus = 5000
)

// Entry is what the device learned about one candidate on one network.
type Entry struct {
	ID        string    `json:"id"`
	Wins      int       `json:"wins"`
	Fails     int       `json:"fails"`
	LatencyMS int64     `json:"latency_ms"` // EWMA of the probe latency
	LastOK    time.Time `json:"last_ok"`
	LastFail  time.Time `json:"last_fail"`
	// FakeSNI is the name that worked, for a decoy entry.
	FakeSNI string `json:"fake_sni,omitempty"`
}

// Network is the memory for one key.
type Network struct {
	Key       string    `json:"key"`
	Winner    string    `json:"winner"`     // candidate ID
	WinnerUDP string    `json:"winner_udp"` // candidate ID for UDP, "" = same as Winner
	Since     time.Time `json:"since"`      // when Winner was set
	Entries   []Entry   `json:"entries"`
	UpdatedAt time.Time `json:"updated_at"`
}

// entry returns the entry for id, adding it when it is missing.
func (n *Network) entry(id string) *Entry {
	for i := range n.Entries {
		if n.Entries[i].ID == id {
			return &n.Entries[i]
		}
	}
	n.Entries = append(n.Entries, Entry{ID: id})
	return &n.Entries[len(n.Entries)-1]
}

// score is the order a remembered candidate gets in the ladder. Higher
// first.
//
//	score = successRate*1000 + min(2000, 100000/latencyMS) - 300*recentFails
//
// A candidate with no history scores 0, so the ladder's own order decides.
func score(e Entry, now time.Time) int {
	total := e.Wins + e.Fails
	if total == 0 {
		return 0
	}
	s := e.Wins * 1000 / total
	if e.LatencyMS > 0 {
		s += min(2000, int(100000/e.LatencyMS))
	}
	if !e.LastFail.IsZero() && now.Sub(e.LastFail) < WinnerDropWindow {
		s -= 300
	}
	return s
}

// stale reports whether an entry is past EntryTTL.
func stale(e Entry, now time.Time) bool {
	return !e.LastOK.IsZero() && now.Sub(e.LastOK) > EntryTTL
}

// trusted reports whether n's winner may be tried first, in one probe.
func (n *Network) trusted(now time.Time) bool {
	if n.Winner == "" || n.dropped(now) {
		return false
	}
	for _, e := range n.Entries {
		if e.ID != n.Winner || stale(e, now) {
			continue
		}
		if e.Wins >= 2 && !e.LastOK.IsZero() && now.Sub(e.LastOK) < WinnerTrust {
			return true
		}
	}
	return false
}

// dropped reports whether n's winner failed enough times to stop being
// tried.
func (n *Network) dropped(now time.Time) bool {
	for _, e := range n.Entries {
		if e.ID != n.Winner {
			continue
		}
		if e.Fails >= 3 && !e.LastFail.IsZero() && now.Sub(e.LastFail) < WinnerDropWindow {
			return true
		}
		if e.Fails >= WinnerDropFails {
			return true
		}
	}
	return false
}

// order sorts candidates for the ladder: the trusted winner first, then the
// rest by score, then the table's own order.
func order(cands []Candidate, n *Network, now time.Time) []Candidate {
	if n == nil {
		return cands
	}
	rank := make(map[string]int, len(cands))
	for i, c := range cands {
		rank[c.ID] = i
	}
	type scored struct {
		c Candidate
		s int
	}
	dropped := n.dropped(now)
	rows := make([]scored, 0, len(cands))
	for _, c := range cands {
		s := rank[c.ID]
		// A winner that failed twice in a row is not tried first: the
		// table's own order decides again until it wins.
		if c.ID != n.Winner || !dropped {
			for _, e := range n.Entries {
				if e.ID == c.ID && !stale(e, now) {
					s = -score(e, now)
				}
			}
		}
		if c.ID == n.Winner && n.trusted(now) {
			s = -WinnerBonus
		}
		rows = append(rows, scored{c, s})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].s < rows[j].s })
	out := make([]Candidate, len(rows))
	for i, r := range rows {
		out[i] = r.c
	}
	return out
}
