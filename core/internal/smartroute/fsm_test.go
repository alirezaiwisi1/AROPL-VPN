package smartroute

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func newTestSupervisor(t *testing.T, on bool) (*Supervisor, *fakeClock) {
	t.Helper()
	clock := newFakeClock()
	return NewSupervisor(filepath.Join(t.TempDir(), "smart-route.json"), on, clock), clock
}

// TestStateMachine walks SPEC §5.4's transitions.
func TestStateMachine(t *testing.T) {
	s, _ := newTestSupervisor(t, false)
	if got := s.Status().State; got != string(StateOff) {
		t.Fatalf("state = %q, want off", got)
	}
	s.SetEnabled(true)
	c, err := s.Choose("cell:43235")
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Status().State; got != string(StateProbing) {
		t.Fatalf("state = %q, want probing", got)
	}
	s.Report("cell:43235", c, true, 200*time.Millisecond)
	st := s.Status()
	if st.State != string(StateConnected) || st.Candidate != c.ID {
		t.Fatalf("status = %+v, want connected on %s", st, c.ID)
	}
	s.Report("cell:43235", c, false, 0)
	if got := s.Status().State; got != string(StateSwitching) {
		t.Fatalf("state = %q, want switching", got)
	}
	s.SetEnabled(false)
	if got := s.Status().State; got != string(StateOff) {
		t.Fatalf("state = %q, want off", got)
	}
}

// TestFailoverMovesToTheNextCandidate is criterion 5.5.1: a failed candidate
// is skipped and the next one is chosen.
func TestFailoverMovesToTheNextCandidate(t *testing.T) {
	s, _ := newTestSupervisor(t, true)
	first, err := s.Choose("cell:43235")
	if err != nil {
		t.Fatal(err)
	}
	s.Report("cell:43235", first, false, 0)
	next, err := s.Choose("cell:43235")
	if err != nil {
		t.Fatal(err)
	}
	if next.ID == first.ID || next.ID != "mozilla-h2-decoy" {
		t.Fatalf("next = %q, want mozilla-h2-decoy", next.ID)
	}
}

// TestDwellStopsASecondSwitch checks minDwell: no switch back within a
// minute of one.
func TestDwellStopsASecondSwitch(t *testing.T) {
	s, clock := newTestSupervisor(t, true)
	c, _ := s.Choose("cell:43235")
	next, ok := s.Next("cell:43235", c)
	if !ok || next.ID != "mozilla-h2-decoy" {
		t.Fatalf("first switch = %+v %v", next, ok)
	}
	clock.Advance(30 * time.Second)
	if _, ok := s.Next("cell:43235", c); ok {
		t.Fatal("a second switch came inside the dwell time")
	}
	clock.Advance(31 * time.Second)
	if _, ok := s.Next("cell:43235", c); !ok {
		t.Fatal("no switch after the dwell time")
	}
}

// TestSwitchBudgetStopsAtThree is criterion 5.5.2: four switches in ten
// minutes stop at three.
func TestSwitchBudgetStopsAtThree(t *testing.T) {
	s, clock := newTestSupervisor(t, true)
	c, _ := s.Choose("cell:43235")
	for i := 0; i < MaxSwitches; i++ {
		if _, ok := s.Next("cell:43235", c); !ok {
			t.Fatalf("switch %d was refused", i+1)
		}
		clock.Advance(MinDwell + time.Second)
	}
	if _, ok := s.Next("cell:43235", c); ok {
		t.Fatalf("a fourth switch came inside the window (max %d)", MaxSwitches)
	}
}

// TestBackoffDoublesToFiveMinutes checks the failed ladder's wait, and that
// a choose inside it is refused.
func TestBackoffDoublesToFiveMinutes(t *testing.T) {
	s, clock := newTestSupervisor(t, true)
	for _, secs := range []int{30, 60, 120, 240, 300, 300} {
		s.Failed()
		if got := s.RetryIn(); got != secs {
			t.Fatalf("retry in %ds, want %ds", got, secs)
		}
		if _, err := s.Choose("cell:43235"); !errors.Is(err, ErrNoRoute) {
			t.Fatalf("choose inside the wait = %v, want ErrNoRoute", err)
		}
		clock.Advance(time.Duration(secs) * time.Second)
	}
}

// TestFasterNeedsThirtyPercent is criterion 5.5.3.
func TestFasterNeedsThirtyPercent(t *testing.T) {
	if Faster(1000*time.Millisecond, 800*time.Millisecond) {
		t.Fatal("an 20 % gain switched for speed")
	}
	if !Faster(1000*time.Millisecond, 700*time.Millisecond) {
		t.Fatal("a 30 % gain did not switch for speed")
	}
	if !Faster(DecoySlow+time.Second, 1900*time.Millisecond) {
		t.Fatal("a slow path did not allow a switch")
	}
}
