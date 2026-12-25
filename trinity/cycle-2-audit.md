# Trinity cycle 2 — cycle 1's changes, their callers, and a whole-repo audit

Scope: everything cycle 1 changed and its callers (settings writes, the
pass hand-over, the preselection, the Telegram switch), plus the whole-repo
ponytail-audit the user asked for (request 7).

## What this repo does
A VPN client: a Go core (`core/`) that signs in to Firefox accounts, gets
Mozilla VPN proxy passes from Guardian and runs a local SOCKS5/HTTP proxy to
Mozilla's servers, with Cloudflare WARP (MASQUE, WireGuard) as fallback or
as the way itself; a Flutter app (`app/`, Android) that drives it over a
loopback HTTP API, plus a web dashboard served by the core. Load assumed:
one person, one phone; a few requests per second from the app's poll.

## Read
Core: `internal/service` (method registry, settings writes, dashboard API and
guard, engine start/connect/reconnect, WARP modes: warp.go, warp_beside.go,
network.go configureAPIRelay, connect.go, sleep.go wake), `internal/proxy`
account pool, `internal/config` save/validate, `internal/securefile`,
`internal/warp` engine start and ways. App: `lib/core` (API, controller,
methods, models, android bridge), the panel and the Telegram switch in
`overview_page.dart`, the WARP section of `settings_page.dart`.
Static checks: `go vet`, `staticcheck` (all packages), `flutter analyze`.

## Findings

### Must fix
1. **"WARP through Mozilla" keeps running under WARP alone**
   (`core/internal/service/network.go:124`) — layer معنا, felt ظاهر (the
   panel says WARP direct), seam ظاهر↔معنا broken, evidence read + test.
   - What this is: `configureAPIRelay` stops the engine that runs WARP
     inside Mozilla's tunnel (`warp.Via`) when "always through WARP" ends.
   - Problem: the WARP way keeps `warp_always` from before, and turning the
     "WARP through Mozilla" switch off only sets `warp_only`. "Always" did not
     end, so `warp.Via` and `warpBeside` stayed up beside WARP alone: a
     second WARP tunnel through the new WARP-alone session, and until WARP
     alone was up the WARP sites and calls went through it.
   - Fix: stop it also when `warpOnly(n)`. One condition.
   - Test: `TestWarpAloneEndsWarpThroughMozilla` (fails without the fix).

### Should fix
2. **App's `MethodChoice.alone` is dead** (`app/lib/core/models.dart`) — lean.
   Its only reader was the removed WARP-only question. Deleted (field, parse,
   test line). The core keeps sending `alone` in the status (wire format,
   and the desktop app reads the same API).

### Not findings (checked)
- `staticcheck`: x/net/http2 Transport/Server APIs are deprecated (SA1019)
  in `proxy` and `controlplane`. They work; moving to net/http's HTTP2
  config is a large, risky change → proposed P2.
- `warp_provision.go:93` empty critical section: an intended wait for a
  running registration (commented). `transport_test.go:94` "identical
  expressions": two calls with side effects, intended.
- ST1005/S1xxx style notes: style, not bugs.

## Cycle 1 re-check
- Pass hand-over: taken once, only for the same Guardian and the account
  `Candidate` gives now, with ≥10 min left; a WARP-alone engine never keeps
  its placeholder pass (it is not stored in `upstream`); a stop during a wake
  keeps nothing (TryLock). An account activated, removed or disabled → no
  reuse. Same quota behavior as `reconnectEngine`.
- Revision: bumped only by `applySettings` (every save GET shows: method,
  location, reset, PUT); account-order writes do not bump it (not shown by
  GET). PUT without a revision unchanged for older clients.
- `editSettings` retries re-run the caller's edit closures; all five are
  idempotent map edits (Telegram switch, Settings `_save`, accounts
  threshold, logs verbose, welcome routing).
- Web dashboard: the settings view reads again each time it opens, so a
  409 only follows a change made while the form was open.

## Seams
- ظاهر↔درب aligned · درب↔معنا aligned · ظاهر↔معنا aligned except P1.

## Proposed, not built
- P1 (from cycle 1): the Telegram call switch on `warp_path` Auto.
- P2: move off deprecated x/net/http2 client/server APIs (>80 lines, touches
  every upstream session).

Verdict: healthy after fix 1. Lean: −8 lines (app `alone`).
Not checked: Kotlin service (`app/android/.../*.kt`), vendored
hev-socks5-tunnel, the relay worker, desktop-only TUN/system-proxy code,
FxA sign-in flows in depth.
