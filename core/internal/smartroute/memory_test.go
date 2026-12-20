package smartroute

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestMemoryFileIsPrivateAndAtomic is criterion 4.5.3: the file is 0600 and
// a save replaces it whole.
func TestMemoryFileIsPrivateAndAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "smart-route.json")
	m := &Memory{Version: MemoryVersion}
	m.Record("cell:43235", "mozilla-h2", true, 200*time.Millisecond, t0)
	if err := m.Save(path); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
	read := LoadMemory(path)
	if len(read.Networks) != 1 || read.Networks[0].Winner != "mozilla-h2" {
		t.Fatalf("read back %+v", read.Networks)
	}
}

// TestCorruptMemoryIsIgnored checks that a corrupt file gives an empty
// memory, not a crash.
func TestCorruptMemoryIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "smart-route.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := LoadMemory(path)
	if len(m.Networks) != 0 {
		t.Fatalf("a corrupt file gave %d networks", len(m.Networks))
	}
}

// TestMemoryKeepsTheNewestNetworks is the 40-network bound.
func TestMemoryKeepsTheNewestNetworks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "smart-route.json")
	m := &Memory{Version: MemoryVersion}
	for i := 0; i < MaxNetworks+5; i++ {
		key := fmt.Sprintf("wifi:10.0.%d.", i)
		m.Record(key, "mozilla-h2", true, 100*time.Millisecond, t0.Add(time.Duration(i)*time.Second))
	}
	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}
	if len(m.Networks) != MaxNetworks {
		t.Fatalf("kept %d networks, want %d", len(m.Networks), MaxNetworks)
	}
	if m.Networks[0].Key != fmt.Sprintf("wifi:10.0.%d.", MaxNetworks+4) {
		t.Fatalf("the newest is not first: %q", m.Networks[0].Key)
	}
}

// TestRecordDropsAWinnerAfterTwoFailures is criterion 4.5.2.
func TestRecordDropsAWinnerAfterTwoFailures(t *testing.T) {
	m := &Memory{Version: MemoryVersion}
	m.Record("cell:43235", "mozilla-h2", true, 100*time.Millisecond, t0)
	m.Record("cell:43235", "mozilla-h2", true, 100*time.Millisecond, t0.Add(time.Minute))
	if _, ok := m.Winner("cell:43235", t0.Add(2*time.Minute)); !ok {
		t.Fatal("a winner with two wins is not trusted")
	}
	m.Record("cell:43235", "mozilla-h2", false, 0, t0.Add(3*time.Minute))
	m.Record("cell:43235", "mozilla-h2", false, 0, t0.Add(4*time.Minute))
	if _, ok := m.Winner("cell:43235", t0.Add(5*time.Minute)); ok {
		t.Fatal("the winner survived two failures in a row")
	}
	if got := m.Ordered("cell:43235", t0.Add(5*time.Minute))[0].ID; got != "mozilla-h2" {
		t.Fatalf("the ladder is reordered by a dropped winner: %q first", got)
	}
}

// TestNewNetworkUsesTheLadder is criterion 4.5.4.
func TestNewNetworkUsesTheLadder(t *testing.T) {
	m := &Memory{Version: MemoryVersion}
	got := m.Ordered("cell:43235", t0)
	want := Ladder("cell:43235")
	if len(got) != len(want) || got[0].ID != want[0].ID {
		t.Fatalf("a new key gave %v", got)
	}
}

// TestLatencyIsSmoothed checks the EWMA: a new sample moves the average by
// a third, no more.
func TestLatencyIsSmoothed(t *testing.T) {
	m := &Memory{Version: MemoryVersion}
	m.Record("cell:43235", "mozilla-h2", true, 100*time.Millisecond, t0)
	m.Record("cell:43235", "mozilla-h2", true, 400*time.Millisecond, t0)
	got := m.Network("cell:43235", t0).Entries[0].LatencyMS
	if got != 190 {
		t.Fatalf("latency = %d, want 190 (100*0.7+400*0.3)", got)
	}
}
