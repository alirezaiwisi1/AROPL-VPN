package smartroute

import (
	"errors"
	"testing"
	"time"
)

// TestCallNeverTakesATCPOnlyCandidate is criterion 6.3.1: with mozilla-h2 as
// the TCP winner, a call takes a UDP-capable candidate, and a second call
// reuses the remembered one.
func TestCallNeverTakesATCPOnlyCandidate(t *testing.T) {
	s, clock := newTestSupervisor(t, true)
	winner, _ := ByID("mozilla-h2")
	s.Report("cell:43235", winner, true, 200*time.Millisecond)
	s.Report("cell:43235", winner, true, 200*time.Millisecond)

	call, err := s.ChooseFor("cell:43235", true)
	if err != nil {
		t.Fatalf("choose call: %v", err)
	}
	if !call.UDP || call.ID != "warp-through-mozilla" {
		t.Fatalf("call candidate = %q (UDP=%v), want warp-through-mozilla", call.ID, call.UDP)
	}
	clock.Advance(time.Second)
	again, err := s.ChooseFor("cell:43235", true)
	if err != nil || again.ID != call.ID {
		t.Fatalf("second call = %q err=%v", again.ID, err)
	}
}

// TestNoUDPPathRefusesAtOnce is criterion 6.3.2: with only Mozilla
// candidates in the ladder, a call fails with refused_no_udp_path in under
// a second.
func TestNoUDPPathRefusesAtOnce(t *testing.T) {
	SetOverrides([]rung{{Key: "", Order: []string{"mozilla-h2", "mozilla-h1"}, Why: "test"}})
	t.Cleanup(ResetOverrides)
	s, _ := newTestSupervisor(t, true)
	started := time.Now()
	if _, err := s.ChooseFor("unknown", true); !errors.Is(err, ErrNoUDPPath) {
		t.Fatalf("err = %v, want ErrNoUDPPath", err)
	}
	if d := time.Since(started); d >= time.Second {
		t.Fatalf("the refusal took %s", d)
	}
}

// TestCallKeepsTheTCPWinner is criterion 6.3.3: choosing a call candidate
// does not move the TCP candidate.
func TestCallKeepsTheTCPWinner(t *testing.T) {
	s, _ := newTestSupervisor(t, true)
	tcp, err := s.ChooseFor("cell:43235", false)
	if err != nil || tcp.ID != "mozilla-h2" {
		t.Fatalf("tcp = %+v err=%v", tcp, err)
	}
	if _, err := s.ChooseFor("cell:43235", true); err != nil {
		t.Fatalf("call: %v", err)
	}
	after, err := s.ChooseFor("cell:43235", false)
	if err != nil || after.ID != tcp.ID {
		t.Fatalf("tcp after the call = %+v err=%v", after, err)
	}
}
