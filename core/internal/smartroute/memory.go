package smartroute

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/securefile"
)

// MemoryVersion is the file's format.
const MemoryVersion = 1

// Memory is the whole file, data/smart-route.json (0600, atomic write). It
// holds no address, no SSID, no MAC, no IMSI and no token: only the network
// key, candidate IDs, counts, latencies and the fake name that worked.
type Memory struct {
	Version  int       `json:"version"`
	Networks []Network `json:"networks"`
}

// LoadMemory reads the file; a missing or corrupt one gives an empty memory
// and one log line, never an error the caller must handle.
func LoadMemory(path string) *Memory {
	m := &Memory{Version: MemoryVersion}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return m
	case err != nil:
		logx.Warn("smart route: the memory file is unreadable, starting empty path=%s err=%s", path, logx.Err(err))
		return m
	}
	var read Memory
	if err := json.Unmarshal(data, &read); err != nil {
		logx.Warn("smart route: the memory file is corrupt, starting empty path=%s err=%s", path, logx.Err(err))
		return m
	}
	if read.Version != MemoryVersion {
		return m
	}
	m.Networks = read.Networks
	return m
}

// Save writes the file atomically, 0600, with the bounds applied: the
// newest MaxNetworks networks, and no entry past EntryTTL.
func (m *Memory) Save(path string) error {
	now := time.Now()
	if err := m.trim(now); err != nil {
		return err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if err := securefile.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	return securefile.WritePrivate(path, data)
}

// trim applies the file's bounds: at most MaxNetworks networks (the newest
// UpdatedAt wins) and no expired entries.
func (m *Memory) trim(now time.Time) error {
	if m.Version != MemoryVersion {
		m.Version = MemoryVersion
	}
	kept := m.Networks[:0]
	for _, n := range m.Networks {
		live := n.Entries[:0]
		for _, e := range n.Entries {
			if !stale(e, now) {
				live = append(live, e)
			}
		}
		n.Entries = live
		kept = append(kept, n)
	}
	m.Networks = kept
	sort.SliceStable(m.Networks, func(i, j int) bool {
		return m.Networks[i].UpdatedAt.After(m.Networks[j].UpdatedAt)
	})
	if len(m.Networks) > MaxNetworks {
		m.Networks = m.Networks[:MaxNetworks]
	}
	return nil
}

// Network returns the memory for a key, adding it when it is missing.
func (m *Memory) Network(key string, now time.Time) *Network {
	for i := range m.Networks {
		if m.Networks[i].Key == key {
			return &m.Networks[i]
		}
	}
	m.Networks = append(m.Networks, Network{Key: key, UpdatedAt: now})
	return &m.Networks[len(m.Networks)-1]
}

// Winner returns the remembered winner for a key when it is still trusted,
// and the table's ladder with it in front otherwise (the gap between the
// caller's key and the lookup is why "cell:" is not sorted by hand here).
func (m *Memory) Winner(key string, now time.Time) (Candidate, bool) {
	n := m.find(key)
	if n == nil || !n.trusted(now) {
		return Candidate{}, false
	}
	c, ok := ByID(n.Winner)
	return c, ok
}

// find returns the memory for a key without adding one.
func (m *Memory) find(key string) *Network {
	for i := range m.Networks {
		if m.Networks[i].Key == key {
			return &m.Networks[i]
		}
	}
	return nil
}

// Entry returns the entry for a candidate on a key, or nil.
func (m *Memory) Entry(key, id string) *Entry {
	n := m.find(key)
	if n == nil {
		return nil
	}
	for i := range n.Entries {
		if n.Entries[i].ID == id {
			return &n.Entries[i]
		}
	}
	return nil
}

// WinnerID is the remembered candidate ID for a key, "" when none.
func (m *Memory) WinnerID(key string) string {
	if n := m.find(key); n != nil {
		return n.Winner
	}
	return ""
}

// WinnerTrusted reports whether the remembered winner may be tried first.
func (m *Memory) WinnerTrusted(key string, now time.Time) bool {
	n := m.find(key)
	return n != nil && n.trusted(now)
}

// Ordered returns the ladder for a key with the memory's order applied.
func (m *Memory) Ordered(key string, now time.Time) []Candidate {
	return order(Ladder(key), m.find(key), now)
}

// Record adds one probe's outcome to a key's memory, and moves the winner
// when the outcome is a success or when the current winner failed twice in
// a row (docs/smart-route/SPEC.md §4.3).
func (m *Memory) Record(key, id string, ok bool, latency time.Duration, now time.Time) {
	n := m.Network(key, now)
	e := n.entry(id)
	if ok {
		e.Wins++
		e.LastOK = now
		if latency > 0 {
			sample := latency.Milliseconds()
			if e.LatencyMS == 0 {
				e.LatencyMS = sample
			} else {
				e.LatencyMS = int64(float64(e.LatencyMS)*(1-EWMAAlpha) + float64(sample)*EWMAAlpha)
			}
		}
		n.Winner, n.Since = id, now
	} else {
		e.Fails++
		e.LastFail = now
		if n.Winner == id && n.dropped(now) {
			n.Winner = ""
		}
	}
	n.UpdatedAt = now
}

// SetWinnerUDP remembers the candidate that carries calls on this key.
func (m *Memory) SetWinnerUDP(key, id string, now time.Time) {
	n := m.Network(key, now)
	n.WinnerUDP = id
	n.UpdatedAt = now
}

// WinnerUDP is the remembered call candidate, with its entry.
func (m *Memory) WinnerUDP(key string, now time.Time) (Candidate, bool) {
	n := m.find(key)
	if n == nil || n.WinnerUDP == "" {
		return Candidate{}, false
	}
	c, ok := ByID(n.WinnerUDP)
	if !ok || stale(Entry{ID: c.ID, LastOK: n.UpdatedAt}, now) {
		return Candidate{}, false
	}
	return c, true
}

// FakeSNI is the name that last worked for a decoy entry.
func (m *Memory) FakeSNI(key, id string) string {
	n := m.find(key)
	if n == nil {
		return ""
	}
	for _, e := range n.Entries {
		if e.ID == id {
			return e.FakeSNI
		}
	}
	return ""
}

// SetFakeSNI records the fake name that worked, and the one that did not.
func (m *Memory) SetFakeSNI(key, id, name string, worked bool, now time.Time) {
	if name == "" {
		return
	}
	n := m.Network(key, now)
	e := n.entry(id)
	if worked {
		e.FakeSNI = name
		n.UpdatedAt = now
	}
}

// String is for a log line: the key and its winner, never an address.
func (n Network) String() string {
	return fmt.Sprintf("%s winner=%q", n.Key, n.Winner)
}
