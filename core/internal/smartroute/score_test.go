package smartroute

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

// TestScoreOrdersLearnedCandidates checks the score's shape: a fast, reliable
// candidate scores higher than a slow, failing one, and an unknown candidate
// scores 0.
func TestScoreOrdersLearnedCandidates(t *testing.T) {
	fast := Entry{ID: "a", Wins: 9, Fails: 1, LatencyMS: 200, LastOK: t0}
	slow := Entry{ID: "b", Wins: 5, Fails: 5, LatencyMS: 2000, LastOK: t0}
	if score(fast, t0) <= score(slow, t0) {
		t.Fatalf("fast %d <= slow %d", score(fast, t0), score(slow, t0))
	}
	if got := score(Entry{ID: "c"}, t0); got != 0 {
		t.Fatalf("unknown scores %d, want 0", got)
	}
}

// TestWinnerFirst is criterion 4.5.1: a winner with Wins >= 2 and a recent
// success is tried first, before the table's own first candidate.
func TestWinnerFirst(t *testing.T) {
	n := &Network{Key: "cell:43235", Winner: "mozilla-h1"}
	e := n.entry("mozilla-h1")
	e.Wins, e.LastOK, e.LatencyMS = 3, t0.Add(-time.Minute), 300
	got := order(Ladder("cell:43235"), n, t0)
	if got[0].ID != "mozilla-h1" {
		t.Fatalf("first is %q, want the winner", got[0].ID)
	}
}

// TestStaleWinnerIsDropped is criterion 4.5.2: a winner with two failures in
// a row is not tried first, and after a week an old success no longer counts.
func TestStaleWinnerIsDropped(t *testing.T) {
	n := &Network{Key: "cell:43235", Winner: "mozilla-h1"}
	e := n.entry("mozilla-h1")
	e.Wins, e.LastOK, e.Fails, e.LastFail = 2, t0.Add(-time.Hour), 2, t0.Add(-time.Minute)
	got := order(Ladder("cell:43235"), n, t0)
	if got[0].ID != "mozilla-h2" {
		t.Fatalf("a dropped winner is still first: %q", got[0].ID)
	}
	old := &Network{Key: "cell:43235", Winner: "mozilla-h1"}
	x := old.entry("mozilla-h1")
	x.Wins, x.LastOK = 9, t0.Add(-8*24*time.Hour)
	if old.trusted(t0) {
		t.Fatal("a success older than a week is still trusted")
	}
}

// TestOrderIsStableForEqualScores checks that two candidates with the same
// score keep the table's order.
func TestOrderIsStableForEqualScores(t *testing.T) {
	cands := Ladder("cell:43235")
	got := order(cands, &Network{Key: "cell:43235"}, t0)
	for i := range cands {
		if cands[i].ID != got[i].ID {
			t.Fatalf("position %d: %q, want %q", i, got[i].ID, cands[i].ID)
		}
	}
}
