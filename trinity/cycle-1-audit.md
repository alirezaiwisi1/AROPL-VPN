# Trinity cycle 1 — quick control panel, modes, settings writes

Base: `feat/clean-route` @ 524b76e. Scope: the user's requests 1–6 (the
panel, its modes in the core, the Telegram call switch, the review findings
of 524b76e). The user lifted "behavior frozen" for these requests only, and
froze the look: no visual change beyond the two removals asked for.

Lens: ظاهر Zaher (what is seen) · درب Dar (door: state, API, bridges) ·
معنا Maana (core rules, engine). Evidence: read (file:line), measured, predicted.

## Findings (ranked Impact × Confidence × Effort)

1. **The Telegram call switch is taken back by the panel** — Must fix.
   `app/lib/core/methods.dart` `preselectionKey` keyed one preselection on
   network **and** remembered route. After a pick connects, the network
   remembers the new route, so the key is new; the next change made outside
   the panel (Telegram call switch, Settings) leaves the status on another
   route, not confirmed yet, and `MethodPreselection.next` put the
   remembered route back. The panel's own taps were protected by
   `pickedByHand` (5f336a3); nothing else was. Felt ظاهر, caused درب.
   Seam ظاهر↔درب broken. Evidence: read. Fix: key on the network alone.
   Test: `methods_test.dart` "a change outside the panel is not taken back…"
   (fails on the old key).
2. **A manual pick connects slower than Auto's wake** — Must fix. Every
   pick restarts the engine (`applySettings` → `RequestRestart`), and the new
   engine's first wake (`engine.go connectEngine`) fetched a new pass: a
   Guardian round (through the relay or WARP where Guardian is filtered),
   and for the Fastest location a new latency measurement, which is reused
   only for the same pass (`ping.go resolveFastestCountry` passKey). A wake
   of a running engine (what Auto does) reuses its pass (`reconnectEngine`).
   Caused معنا, felt ظاهر. Evidence: read. Fix: the stopping engine leaves
   its pass in the pool (`AccountPool.KeepPass`), the next engine's first
   wake takes it once, only for the account in use, the same Guardian and
   ≥10 min left (`TakePass`). Test: `proxy/accounts_test.go
   TestKeptPassIsTakenOnce`.
3. **A picked way can run on WARP alone** — Must fix. `warpOnly()`
   (`warp.go:124`) is true while `warpOnlyFallback` is set (Automatic or
   "always through WARP" fell back to WARP alone). Saving another way did
   not clear it (only Connect and a network change did), so "Mozilla
   through WARP" or "WARP through Mozilla" picked in the panel ran on WARP
   alone for up to 10 min. Seam ظاهر↔معنا broken (panel says one way, engine
   runs another). Fix: `applySettings` clears it when the network settings
   change. Test: `TestPickedWayEndsWarpAloneStandIn` (fails without it).
4. **The WARP-only question blocks mode switching** — user request 1.
   `confirmWarpOnly` (widgets.dart) stood between a tap on WARP/WireGuard and
   the pick, in the panel and in Settings. Removed with its three strings
   (15 ARB files, regenerated l10n) and the test steps that answered it; the
   tests now assert no dialog appears.
5. **Stale full-settings save reverts a pick** — review finding 6a. PUT
   /api/settings saved whatever the page read. Fix: GET returns `revision`
   (`Daemon.settingsRev`, bumped by `applySettings`), PUT with an older one →
   409; without one (older clients, the desktop app) as before. The app's
   `editSettings` reads again and re-applies its edit on 409 (3 tries); the
   web dashboard re-reads and says so. Tests: `TestStaleSettingsSaveIsRefused`,
   `core_controller_test.dart` "a settings edit does not save over a change
   made meanwhile".
6. **Failed save leaves memory ≠ disk** — review finding 6b. `editSettings`
   and `accountsChanged` changed `d.cfg` before `config.Save`. Fix: work on a
   copy, assign after a successful save. Test:
   `TestFailedSettingsSaveChangesNothing` (fails on the old code).
7. **Two descriptions under the Telegram call switch when on** — request 5.
   The status line and the 10 pt warning both showed; the warning now shows
   only while the switch is off.
8. **Dead harness and notes** — review finding 6c. `method_timing_test.go`
   (skipped in CI) and `docs/notes/` deleted; nothing else referenced them.

## Mode check (request 2) — what each way really runs

| Way (+switch) | Settings | Engine path | Verdict |
|---|---|---|---|
| Auto | warp_enabled, !always, !only | Mozilla direct, WARP after warpHeadStart / on failure | as named |
| Mozilla | warp_enabled=false | `connectWithWarp` returns `connect` directly; `warpRoute` never WARP | as named |
| Mozilla + Mozilla through WARP | always, path direct, MASQUE | `useWarp` then Mozilla inside WARP; WARP alone if Mozilla fails | as named (after finding 3) |
| Mozilla + through WireGuard | always, path direct, wg | same, engine on WireGuard ways only (`waysFor`) | as named |
| WARP | warp_only, MASQUE | `connectWarpOnly`, MASQUE ways only | WARP direct only |
| WARP + WARP through Mozilla | always, path mozilla, !only | `connectBeside` | as named (after finding 3) |
| WARP + gool | warp_only, gool | gool protocol | as named |
| WireGuard | warp_only, wg | `connectWarpOnly`, ways plain/-6 over WireGuard | WireGuard only |

Open: with `warp_path` Auto (the default) the Telegram call switch sets
"always through WARP", which races WARP's gateways and WARP through Mozilla
(`raceWarp`), while the panel shows it as "Mozilla + Mozilla through WARP".
Which path the switch should pick is the user's decision (proposed P1).

## Seams after the cycle
- ظاهر↔درب: aligned (panel no longer overrides other changes).
- درب↔معنا: aligned (stale saves refused; memory follows disk).
- ظاهر↔معنا: strained only for P1 (Auto path under the Telegram switch).

## Proposed, not built
- P1: Telegram call switch with `warp_path` Auto — decide direct / through
  Mozilla / race, and how the panel names it (needs the user; may need a
  label change, which is frozen).

## Test isolation found on the way
- `lazy_test.go runLazyDaemon`: an automatic connection test of one test
  outlived its daemon and read `netcheck.Check` while the next test replaced
  it (`go test -race` failed once on this branch, once in 3 runs; the quicker
  restart of finding 2 made the overlap likelier). The cleanup now waits for
  it (≤5 s). Test-only.

## Tests run (sandbox, linux/arm64)
- `go vet ./...`, `go test ./...` (all packages), `go test -race
  ./internal/service ./internal/proxy`: pass.
- `flutter analyze`: no issues. `flutter test`: 240 passed (base 238).
