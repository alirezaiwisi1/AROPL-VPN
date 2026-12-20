package smartroute

import (
	"strings"
	"sync"
)

// rung is one row of the built-in table: the order the ladder tries for a
// network key, and the reason the UI line shows.
type rung struct {
	Key   string // prefix of netfinger.Key
	Order []string
	Why   string
}

// ladders are the default candidates per operator key prefix, first try
// first. The reasons are hypotheses until a device test replaces them
// (docs/smart-route/SPEC.md §2.2).
var ladders = []rung{
	{"cell:43235", []string{
		"mozilla-h2", "mozilla-h2-decoy",
		// Irancell is reported to pass WireGuard (SPEC §12).
		"warp-wg", "warp-wg-mozilla",
		"mozilla-h2-split",
		"mozilla-h1", "mozilla-h1-decoy",
		"warp-masque-h2", "warp-masque-h2-frag", "warp-masque-h2-sni",
		"warp-through-mozilla", "warp-gool",
	}, "plain HTTPS first; the spoof fixes an SNI filter; WireGuard next where the operator passes it; WARP last because its gateways are often blocked"},
	{"cell:43211", []string{
		"mozilla-h2", "mozilla-h2-decoy", "mozilla-h2-split", "mozilla-h1",
		"warp-through-mozilla", "warp-masque-h2-frag", "warp-masque-h2",
	}, "Mozilla answers here; WARP only inside it"},
	{"cell:43220", []string{
		"mozilla-h2", "mozilla-h2-decoy", "warp-masque-h2", "warp-masque-h2-frag",
		"mozilla-h1", "warp-through-mozilla",
	}, "Mozilla first, WARP directly next (fewer reports of blocking than the two big operators)"},
	{"cell:43214", []string{
		"mozilla-h2", "mozilla-h1", "mozilla-h2-decoy", "warp-masque-h2",
		"warp-masque-h2-frag", "warp-through-mozilla",
	}, "fixed networks cut long connections more than they filter names"},
	{"wifi:", []string{
		"mozilla-h2", "mozilla-h1", "mozilla-h2-decoy", "warp-masque-h2-frag",
		"warp-masque-h2", "warp-through-mozilla",
	}, "an unknown fixed network: try the cheapest paths first"},
	{"", []string{
		"mozilla-h2", "mozilla-h2-decoy", "mozilla-h1", "warp-masque-h2-frag",
		"warp-masque-h2", "warp-through-mozilla",
	}, "unknown network"},
}

// builtin is the table plus any file-backed override (priors, task 15).
// It is replaced whole, so a reader never sees half of it.
var builtin struct {
	sync.RWMutex
	rungs []rung
}

// SetOverrides replaces the table with the priors' order for the keys they
// name, and the built-in table for the rest (docs/smart-route/SPEC.md §7.4:
// a prior never overrides a device winner; the memory does that above this).
func SetOverrides(rows []rung) {
	builtin.Lock()
	defer builtin.Unlock()
	builtin.rungs = rows
}

// ResetOverrides drops the overrides: the built-in table again.
func ResetOverrides() { SetOverrides(nil) }

// table returns the rows in force: the overrides if any, else ladders.
func table() []rung {
	builtin.RLock()
	defer builtin.RUnlock()
	if len(builtin.rungs) > 0 {
		return builtin.rungs
	}
	return ladders
}

// Rung returns the row for a key: the longest prefix that matches. A key of
// "" gives the last row (unknown network).
func Rung(key string) rung {
	rows := table()
	best, found := rows[len(rows)-1], false
	longest := -1
	for _, r := range rows {
		if r.Key == "" || strings.HasPrefix(key, r.Key) {
			if len(r.Key) > longest {
				best, longest, found = r, len(r.Key), true
			}
		}
	}
	if !found {
		return rung{Why: "unknown network"}
	}
	return best
}

// Why is the reason the UI shows for a key.
func Why(key string) string { return Rung(key).Why }

// Ladder returns the ordered candidates for a key, with the unknown IDs
// dropped (a prior may name one this build does not have).
func Ladder(key string) []Candidate {
	return LadderGate(key, nil)
}

// LadderGate is Ladder with candidates the build cannot use removed: no
// WARP when it is off or not compiled, no decoy when the layer is off.
func LadderGate(key string, keep func(Candidate) bool) []Candidate {
	ids := Rung(key).Order
	out := make([]Candidate, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		c, ok := ByID(id)
		if !ok || seen[id] {
			continue
		}
		if keep != nil && !keep(c) {
			continue
		}
		seen[id] = true
		out = append(out, c)
	}
	return out
}
