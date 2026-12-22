# Cycle 1: the whole connection path

Scope: every entry point that can start, stop or switch a connection. Read:
`internal/service/daemon.go` (settings, engine supervision, network changes),
`engine.go` (start, connect, reconnect, failover), `method.go` (the methods,
their options and the per-network memory), `dashboard_api.go` and
`dashboard.go` (the API the app taps), `warp.go` / `warp_beside.go` (WARP
MASQUE, WireGuard and the WARP-through-Mozilla paths), `internal/proxy`
(sessions, transports, HTTP/1.1, HTTP/2, HTTP/3, SNI spoofing, conntest).

## What was broken

**B1. A settings change could be lost when two landed at once.**
`daemon.go` had one mutex (`mu`) around the settings, and every writer read
the settings, changed one thing, and saved them *after* letting the mutex go
(`saveConfig`, `updateSettings`). Two writers at once (a mode pick from the
panel and a location from the app, or an account change and a settings save)
each read the same starting copy; the later save wrote the earlier change
back out, in memory and on disk. Measured before the fix: a mode pick and a
location set at the same time lost one of them in **25 of 25 rounds**.

**B2. `handleMethod` (the panel's tap) was one of those writers.**
`dashboard_api.go` / `method.go` read `s.d.config()`, built the new settings
from that copy, and called `updateSettings`. A tap's own change was saved
over an unrelated change landing in between. Its two refusals (an unknown
method and a build without the WARP engine) were answered as 400/409 from
inside the same copy, so they had to keep those statuses once the read was
moved under the lock.

## What changed

- `daemon.go`: a second mutex, `settingsMu`, held for the *whole* of a
  settings write (read, change, save), with `mu` taken inside it. Order
  everywhere: `settingsMu`, then `mu`. `updateSettings` takes it, and a new
  `changeSettings(fn, newPassword)` runs the caller's edit and the save as
  one write, so an edit from a caller cannot be saved over.
- `daemon.go`: `accountsChanged` keeps the reconcile and the save as one
  settings write.
- `method.go`: `handleMethod` makes its pick inside `changeSettings`, with
  the two refusals as sentinels (`errNoMethodChoice` → 400,
  `errWarpUnavailable` → 409) decided after the lock is released, so the
  statuses the app knows are unchanged.
- `dashboard_api.go`: `handleSettingsReset` and `SetSystemProxy` edit through
  `changeSettings` instead of changing a copy and saving it later.
- `dashboard.go`: `SetDashboardLogin` likewise.

## Bugs found and fixed

| Bug | File | Fix | Test |
| --- | --- | --- | --- |
| B1 concurrent settings writes lost one change | `daemon.go` | `settingsMu` + `changeSettings`, one write per change | `TestSettingsChangesAtOnceKeepBoth`, `TestSettingsWriteWaitsForAnother` |
| B2 a panel tap could be saved over | `method.go`, `dashboard_api.go`, `dashboard.go` | the pick is made inside `changeSettings`; sentinels keep 400/409 | `TestPanelMethodUnavailable` (pre-existing) plus the two above |

Nothing else was changed on suspicion: the engine lifetime, the listener and
the WARP paths were read and left as they are (see `04-final-review.md` for
what was checked and why they were not touched).

## Evidence

- Before, in `feat/clean-route`'s own tree: mode pick + location at once lost
  one change in 25 of 25 rounds (memory) and 25 of 25 (disk), with
  `-race` clean, so this was a real ordering bug rather than a data race.
- After: `TestSettingsChangesAtOnceKeepBoth` passes 25 of 25 rounds on both
  the memory and the file; `TestSettingsWriteWaitsForAnother` shows the
  second write waiting rather than running on half-changed settings.

## Timing (cycle 1)

The connect-time harness (`core/internal/service/method_timing_test.go`, in
cycle 3) has the numbers: the same eleven routes, before and after, in
`04-final-review.md`.
