package proxy

import (
	"testing"
	"time"
)

// The figures describe the window that ended: min, median, p90 and average
// of the lives kept, and the window itself never grows.
func TestSessionStatsSummariseLives(t *testing.T) {
	var r livesRing
	for _, d := range []time.Duration{10 * time.Second, 20 * time.Second, 30 * time.Second, 40 * time.Second} {
		r.note(d)
	}
	s := r.stats()
	if s == nil || s.Count != 4 {
		t.Fatalf("stats %+v, want 4 lives", s)
	}
	if s.MinMS != 10_000 || s.MedMS != 30_000 || s.P90MS != 40_000 || s.AvgMS != 25_000 {
		t.Fatalf("min/median/p90/avg = %d/%d/%d/%d, want 10000/30000/40000/25000", s.MinMS, s.MedMS, s.P90MS, s.AvgMS)
	}
}

func TestSessionStatsKeepAFixedWindow(t *testing.T) {
	var r livesRing
	for i := 1; i <= sessionLivesWindow+25; i++ {
		r.note(time.Duration(i) * time.Second)
	}
	s := r.stats()
	if s == nil || s.Count != sessionLivesWindow {
		t.Fatalf("stats %+v, want the last %d lives", s, sessionLivesWindow)
	}
	// The 26 oldest fell out, so the window starts at 26 s.
	if s.MinMS != 26_000 {
		t.Fatalf("min %d ms, want 26000: the window did not roll", s.MinMS)
	}
}

func TestSessionStatsBeforeAnyEnded(t *testing.T) {
	var r livesRing
	if s := r.stats(); s != nil {
		t.Fatalf("stats %+v before any session ended", s)
	}
}

// Only the pool's sessions are recorded: a ping's session (TunnelMeter,
// about a second, one per country) has no slot and must not fill the
// record with lives no network cut.
func TestOnlyPoolSessionsAreRecorded(t *testing.T) {
	sessionLives = livesRing{}
	t.Cleanup(func() { sessionLives = livesRing{} })
	ping := &h2ProxySession{opened: time.Now().Add(-time.Second)}
	_ = ping.Close()
	if s := SessionStatsNow(); s != nil {
		t.Fatalf("a ping's session was recorded: %+v", s)
	}
	pooled := &h2ProxySession{opened: time.Now().Add(-time.Minute)}
	pooled.setLabel("1/3")
	_ = pooled.Close()
	if s := SessionStatsNow(); s == nil || s.Count != 1 {
		t.Fatalf("the pool's session was not recorded: %+v", s)
	}
}

// With proxy.upstream_connections 1 there is no pool: the controller's only
// session is still the user's traffic, so it is labelled and recorded too.
func TestSoleSessionIsRecorded(t *testing.T) {
	sessionLives = livesRing{}
	t.Cleanup(func() { sessionLives = livesRing{} })
	s, err := labelSole(&h2ProxySession{opened: time.Now().Add(-time.Minute)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.(*h2ProxySession).slotName(); got != "1/1" {
		t.Fatalf("slot %q, want 1/1", got)
	}
	_ = s.Close()
	if st := SessionStatsNow(); st == nil || st.Count != 1 {
		t.Fatalf("the only session was not recorded: %+v", st)
	}
}
