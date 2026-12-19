package smartroute

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// The probe's bounds (docs/smart-route/SPEC.md §2.4).
const (
	// ProbeURL is the test URL: small, and its body proves that the far end
	// carried bytes, not only a handshake.
	ProbeURL = "https://www.cloudflare.com/cdn-cgi/trace"
	// ProbeBodyMust is what the body must contain.
	ProbeBodyMust = "ip="
	// ProbeTimeout bounds one candidate.
	ProbeTimeout = 2500 * time.Millisecond
	// LadderMax bounds the whole ladder.
	LadderMax = 10 * time.Second
	// ProbeParallel is how many candidates run at once.
	ProbeParallel = 3
	// ProbeMaxCount is how many candidates one ladder tries.
	ProbeMaxCount = 6
)

// ErrNoRoute means every candidate failed.
var ErrNoRoute = errors.New("no route")

// ErrNoNetwork means the network went away during the ladder: the last
// known route is kept, nothing switches.
var ErrNoNetwork = errors.New("no network")

// Transport opens one probe. The real implementation builds a short session
// through the same constructors the engine uses; the tests use a table of
// results.
type Transport interface {
	Probe(ctx context.Context, c Candidate) (time.Duration, error)
}

// Clock is the ladder's time: time.Now and time.After in the engine, a fake
// clock in the tests.
type Clock interface {
	Now() time.Time
	After(time.Duration) <-chan time.Time
}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// RealClock is the wall clock.
var RealClock Clock = realClock{}

// Result is one candidate's probe.
type Result struct {
	Candidate Candidate
	OK        bool
	Latency   time.Duration
	Err       error
	ProbedAt  time.Time
}

// RunLadder tries the candidates, first first: 3 at once, a new one as soon
// as one fails, and the first success ends the run. It returns that success
// and every result it has; the error is ErrNoNetwork when the caller's
// context ends, and ErrNoRoute with the per-candidate errors joined when
// they all fail or the ladder's time is up.
func RunLadder(ctx context.Context, cands []Candidate, t Transport, clk Clock) (Result, []Result, error) {
	if clk == nil {
		clk = RealClock
	}
	if len(cands) > ProbeMaxCount {
		cands = cands[:ProbeMaxCount]
	}
	if len(cands) == 0 {
		return Result{}, nil, ErrNoRoute
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// The ladder's own deadline, on the given clock.
	deadline := make(chan struct{})
	var once sync.Once
	stopDeadline := func() { once.Do(func() { close(deadline) }) }
	defer stopDeadline()
	go func() {
		timer := clk.After(LadderMax)
		select {
		case <-timer:
			cancel()
		case <-deadline:
		}
	}()

	jobs := make(chan Candidate)
	results := make(chan Result, len(cands))
	go func() {
		defer close(jobs)
		for _, c := range cands {
			select {
			case jobs <- c:
			case <-runCtx.Done():
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for i := 0; i < min(ProbeParallel, len(cands)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				results <- probeOne(runCtx, t, c, clk)
			}
		}()
	}
	go func() { wg.Wait(); close(results) }()

	var done []Result
	for {
		select {
		case r, ok := <-results:
			if !ok {
				return Result{}, done, ladderError(ctx, done)
			}
			done = append(done, r)
			if r.OK {
				cancel() // the later ones would only cost quota and time
				return r, done, nil
			}
		case <-runCtx.Done():
			// The deadline (or the caller): take what is already in the
			// channel, then report.
		drain:
			for {
				select {
				case r, ok := <-results:
					if !ok {
						break drain
					}
					done = append(done, r)
				default:
					break drain
				}
			}
			return Result{}, done, ladderError(ctx, done)
		}
	}
}

// ladderError says why the ladder gave nothing.
func ladderError(ctx context.Context, done []Result) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %v", ErrNoNetwork, err)
	}
	errs := make([]error, 0, len(done))
	for _, r := range done {
		if r.Err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.Candidate.ID, r.Err))
		}
	}
	if len(errs) == 0 {
		errs = append(errs, errors.New("the ladder ended"))
	}
	return fmt.Errorf("%w: %w", ErrNoRoute, errors.Join(errs...))
}

// probeOne runs one candidate with its own timeout on the given clock.
func probeOne(ctx context.Context, t Transport, c Candidate, clk Clock) Result {
	started := clk.Now()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := make(chan struct{})
	go func() {
		select {
		case <-clk.After(ProbeTimeout):
			cancel()
		case <-timer:
		}
	}()
	latency, err := t.Probe(ctx, c)
	close(timer)
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return Result{Candidate: c, OK: err == nil, Latency: latency, Err: err, ProbedAt: started}
}
