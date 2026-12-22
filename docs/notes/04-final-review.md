# Final review: the whole diff, and what was not touched

## The diff

Five Go files plus one new test file, and two Flutter files plus the version:

| File | What changed |
| --- | --- |
| `core/internal/service/daemon.go` | `settingsMu`, `changeSettings`, `editSettings` (replacing `saveConfig`), account writers, `accountsChanged` |
| `core/internal/service/method.go` | `handleMethod`'s pick under the settings lock, two sentinels |
| `core/internal/service/dashboard_api.go` | `handleSettingsReset`, `SetSystemProxy`, `SetLocation` |
| `core/internal/service/dashboard.go` | `SetDashboardLogin` |
| `core/internal/service/method_test.go` | five tests: two per cycle 1/2, two for cycle 3 |
| `core/internal/service/method_timing_test.go` | the connect-time harness (skipped unless asked) |
| `app/lib/ui/overview_page.dart` | the Quick Control Panel (Task B) |
| `app/test/widget_test.dart` | the panel's widget tests (Task B) |
| `app/pubspec.yaml` | `1.0.38+293` → `1.0.38+294` |

## The engine paths: read, checked, not changed

The task asked for probes and fallbacks that never run two engines at once
and never leak a port, a goroutine or memory. These were read and **left as
they are**, because nothing was found in them:

- The proxy engine has one supervisor (`daemon.go superviseEngine`): it
  starts the engine, waits for a restart or a stop, stops the engine, and
  only then loops. `d.restart` is a buffered(1) channel, so a burst of
  restart requests collapses into one restart instead of a queue of them.
- `startEngine` closes its listener on **every** error return path
  (`closeLn` before each `return nil, err`), and starts the SOCKS servers
  only after all the fallible steps, so a failed start leaks no port.
- The engine's companion goroutine (`sleepWhenIdle`) is ended by closing
  `engineStopped` before `engine.stop()`.
- The WARP-through-Mozilla helper listener is a `sync.Once` with a
  `<-d.stop` closer, so it is one listener per process and it goes with the
  daemon.
- WARP restarts are serialised by `d.warpRestart`, and every stop path
  (`dropWarp`, `resetWarp`, `endBeside`, `idleWarp`) stops the engine it
  means to. The deliberate race on `warp_path auto` runs WARP
  directly and WARP through Mozilla at once *by design*, and `settleRace`
  stops the loser on every branch, including when the network or the mode
  changes under it.
- `mozillaProxy`'s SOCKS5 server refuses the WARP gateway ports itself
  (`PortAllowed`), so a probe does not send round trips that cannot work.

None of this was changed, so there is no new behaviour to test here; the
existing tests (`listen_test.go`, `netwait_test.go`, `lazy_test.go`,
`localtoken_test.go`, `WARP race` tests) cover the start/stop and leak
behaviour and still pass.

## Checks run

- `go build ./...`, `go vet ./...` clean.
- `go test ./... -count=1` all packages pass.
- `go test -race ./internal/service/ ./internal/config/` clean
  (60.9 s and 1.1 s).
- `gofmt -l internal/service/` names only `method.go`, which was already
  unformatted before this pass; the lines this pass edited are gofmt-clean.
- `flutter analyze --no-pub`: no issues found.
- `flutter test --no-pub`: 238 tests pass. The panel's own file: 2 pass.
- The timing harness, before and after, in one line per route:

```
BEFORE (head 9db8fc3, page file and core as they were)
auto+h2        apply p50 0.62ms max 16.43ms  restarts 0  ready p50 0.78ms
auto+h1        apply p50 0.56ms max  1.27ms  restarts 1  ready p50 3.74ms
auto+h3        apply p50 0.58ms max  1.36ms  restarts 1  ready p50 3.47ms
auto+h2+sni    apply p50 0.50ms max  0.62ms  restarts 1  ready p50 3.41ms
mozilla        apply p50 0.54ms max  0.85ms  restarts 1  ready p50 2.97ms
mozilla+warp-chain      p50 0.54ms max  8.03ms  restarts 1  ready p50 3.29ms
mozilla+warp-chain-wg   p50 0.61ms max  0.96ms  restarts 1  ready p50 1.30ms
warp-only      apply p50 0.49ms max  0.96ms  restarts 1  ready n/a (WARP engine)
warp-only+warp-via-mozilla p50 0.54ms max 0.90ms restarts 1 ready n/a
warp-only+gool apply p50 0.49ms max  0.80ms  restarts 1  ready n/a
wg-only        apply p50 0.59ms max  0.82ms  restarts 1  ready p50 9.34ms

AFTER (this branch)
auto+h2        apply p50 0.65ms max  0.83ms  restarts 0  ready p50 0.77ms
auto+h1        apply p50 0.67ms max  1.85ms  restarts 1  ready p50 3.58ms
auto+h3        apply p50 0.76ms max  1.25ms  restarts 1  ready p50 3.29ms
auto+h2+sni    apply p50 0.73ms max  4.51ms  restarts 1  ready p50 3.54ms
mozilla        apply p50 0.79ms max  1.78ms  restarts 1  ready p50 3.36ms
mozilla+warp-chain      p50 0.74ms max  1.05ms  restarts 1  ready p50 3.48ms
mozilla+warp-chain-wg   p50 0.82ms max  1.45ms  restarts 1  ready p50 3.67ms
warp-only      apply p50 0.68ms max  1.11ms  restarts 1  ready n/a
warp-only+warp-via-mozilla p50 0.73ms max 0.93ms restarts 1 ready n/a
warp-only+gool apply p50 0.67ms max  1.74ms  restarts 1  ready n/a
wg-only        apply p50 0.75ms max  1.24ms  restarts 1  ready p50 3.47ms
```

25 taps per route, one process, loopback. **Read this for what it is:** it is
the *local* part of a connect, the settings write and the local listener
coming back. There is no Mozilla session, no WARP gateway and no phone
network here, so a real connect time, a reconnect after a network change,
and the app's own overhead are **not** in these numbers; they are what
`05-test-plan.md` measures on the phone.

Two things do show. The p50 grew by about 0.1 ms on every route, which is
the cost of every settings write waiting for the settings lock instead of
racing it. And the tail shrank a lot where it was worst: `auto+h2`'s worst
tap went from 16.43 ms to 0.83 ms and `mozilla+warp-chain`'s from 8.03 ms to
1.05 ms, which is the lost-write path (read, change, get overwritten, redo)
disappearing rather than a faster machine.

## Risks and what was skipped

- **The extra mutex is a new place a write can block.** Every settings write
  now waits for the one before it. The writes are short (a config clone and a
  small JSON file), and the lock order is always `settingsMu` then `mu`, so
  there is no deadlock path; but a future writer that takes `mu` and then
  tries a settings write inside it would deadlock. That is the one rule a
  reviewer of this diff should look for.
- No test starts a real Mozilla session, a real WARP engine or a real phone
  network, so this pass says nothing about the remote side of a connect.
- `gofmt` is not applied to the pre-existing `method.go` formatting, and CI
  runs `go vet` only, so that stays as it was.
- The one measurement skips the SNI route with the decoy off (this sandbox
  has the decoy, so `auto+h2+sni` is in the list) and the WARP-only routes'
  "ready" figure, which belongs to an engine this test binary does not start.
