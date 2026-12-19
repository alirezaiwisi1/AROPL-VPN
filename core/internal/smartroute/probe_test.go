package smartroute

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock is the ladder's time in the tests: timers fire only when the
// test advances it.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	at time.Time
	ch chan time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: t0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now.Add(d), ch: make(chan time.Time, 1)}
	c.timers = append(c.timers, t)
	return t.ch
}

// Advance moves the clock forward and fires the timers that are due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	due := c.timers[:0]
	var fire []*fakeTimer
	for _, t := range c.timers {
		if t.at.After(c.now) {
			due = append(due, t)
		} else {
			fire = append(fire, t)
		}
	}
	c.timers = due
	c.mu.Unlock()
	for _, t := range fire {
		t.ch <- c.now
	}
}

// fakeTransport is a table of results, and counts what it started.
type fakeTransport struct {
	mu      sync.Mutex
	started []string
	probe   func(ctx context.Context, c Candidate) (time.Duration, error)
}

func (t *fakeTransport) Probe(ctx context.Context, c Candidate) (time.Duration, error) {
	t.mu.Lock()
	t.started = append(t.started, c.ID)
	t.mu.Unlock()
	return t.probe(ctx, c)
}

func (t *fakeTransport) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.started)
}

var runClock = newFakeClock()

// TestLadderReturnsTheOnlySuccess is criterion 2.6.1: with only the fourth
// candidate working, the ladder returns it, with its latency, and starts no
// more than probeMaxCount probes.
func TestLadderReturnsTheOnlySuccess(t *testing.T) {
	tr := &fakeTransport{probe: func(_ context.Context, c Candidate) (time.Duration, error) {
		if c.ID == "mozilla-h1" {
			return 300 * time.Millisecond, nil
		}
		return 0, errors.New("refused")
	}}
	best, all, err := RunLadder(context.Background(), Ladder("cell:43235"), tr, runClock)
	if err != nil {
		t.Fatalf("ladder: %v", err)
	}
	if best.Candidate.ID != "mozilla-h1" || !best.OK {
		t.Fatalf("winner = %+v, want mozilla-h1", best)
	}
	if best.Latency != 300*time.Millisecond {
		t.Fatalf("latency = %v", best.Latency)
	}
	if tr.count() > ProbeMaxCount || len(all) > ProbeMaxCount {
		t.Fatalf("started %d probes, limit is %d", tr.count(), ProbeMaxCount)
	}
}

// TestFirstSuccessCancelsTheRest checks the run ends at the first success:
// the slower probe is cancelled, and nothing new starts afterwards.
func TestFirstSuccessCancelsTheRest(t *testing.T) {
	cancelled := make(chan struct{}, 1)
	tr := &fakeTransport{probe: func(ctx context.Context, c Candidate) (time.Duration, error) {
		if c.ID != "mozilla-h2-decoy" {
			<-ctx.Done()
			cancelled <- struct{}{}
			return 0, ctx.Err()
		}
		time.Sleep(50 * time.Millisecond)
		return 30 * time.Millisecond, nil
	}}
	best, _, err := RunLadder(context.Background(), Ladder("cell:43235"), tr, runClock)
	if err != nil || best.Candidate.ID != "mozilla-h2-decoy" {
		t.Fatalf("best = %+v err = %v", best, err)
	}
	select {
	case <-cancelled:
	case <-time.After(2 * time.Second):
		t.Fatal("the slower probe was not cancelled")
	}
	time.Sleep(50 * time.Millisecond) // let a queued job finish starting
	started := tr.count()
	time.Sleep(100 * time.Millisecond)
	if got := tr.count(); got != started {
		t.Fatalf("probes kept starting after the success: %d then %d", started, got)
	}
}

// TestProbeNeedsARealResponse is criterion 2.6.3: a candidate that completes
// the handshake and carries nothing is a failure.
func TestProbeNeedsARealResponse(t *testing.T) {
	stall := errors.New("handshake completed, no body")
	tr := &fakeTransport{probe: func(context.Context, Candidate) (time.Duration, error) {
		return 0, stall
	}}
	_, _, err := RunLadder(context.Background(), Ladder("cell:43235"), tr, runClock)
	if !errors.Is(err, ErrNoRoute) || !errors.Is(err, stall) {
		t.Fatalf("err = %v, want ErrNoRoute with the stall", err)
	}
}

// TestLadderIsBoundedByItsClock is criterion 2.6.2: with a fake clock the
// ladder ends at its own deadline even when every probe waits.
func TestLadderIsBoundedByItsClock(t *testing.T) {
	clock := newFakeClock()
	var finished atomic.Bool
	tr := &fakeTransport{probe: func(ctx context.Context, _ Candidate) (time.Duration, error) {
		<-ctx.Done()
		finished.Store(true)
		return 0, ctx.Err()
	}}
	done := make(chan error, 1)
	go func() {
		_, _, err := RunLadder(context.Background(), Ladder("cell:43235"), tr, clock)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond) // let the first probes start
	clock.Advance(LadderMax)
	select {
	case err := <-done:
		if !errors.Is(err, ErrNoRoute) {
			t.Fatalf("err = %v, want ErrNoRoute", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the ladder outlived its deadline")
	}
	if !finished.Load() {
		t.Fatal("the probes were not cancelled")
	}
}

// TestLadderKeepsTheRouteWhenTheNetworkGoes is criterion 2.5's first row.
func TestLadderKeepsTheRouteWhenTheNetworkGoes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tr := &fakeTransport{probe: func(ctx context.Context, _ Candidate) (time.Duration, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}}
	done := make(chan error, 1)
	go func() {
		_, _, err := RunLadder(ctx, Ladder("cell:43235"), tr, runClock)
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNoNetwork) {
			t.Fatalf("err = %v, want ErrNoNetwork", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the ladder did not stop with the network")
	}
}

// TestNoTwoLaddersChecksTheRunIsSafe: two ladders at once, run with -race,
// share no state.
func TestNoTwoLaddersChecksTheRunIsSafe(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr := &fakeTransport{probe: func(context.Context, Candidate) (time.Duration, error) {
				return 0, errors.New("refused")
			}}
			_, _, _ = RunLadder(context.Background(), Ladder("cell:43235"), tr, runClock)
		}()
	}
	wg.Wait()
}
