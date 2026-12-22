# Trinity cycle 3 — cycle 2's change, its callers, and the Android network name

Scope: what cycle 2 changed (`configureAPIRelay` ending WARP through
Mozilla under WARP alone; the app's `MethodChoice.alone`) and its callers,
a second look at cycle 1's panel preselection, plus one unread area: the
Android service's network naming (`CoreService.kt` `reportIdentity`,
`mobile.SetNetworkIdentity`, `netstate.SetIdentity`). Load assumed: one
person, one phone; the app polls status about once a second.

## Read
Core: every `configureAPIRelay` caller (applySettings and its rollback,
network change, wake, `fallBackToWarpOnly`/`clearWarpFallback`, beside:
`besideOn`, `settleRace`, `recheckWarpDirect`, `connectBeside`, `endBeside`,
`raceWarp`), `connectWithWarp`, `networkChange`/`reconnectOnNewNetwork`
(`only` is checked before `always`), `Shutdown`; the settings revision
(`settingsRev`: only `applySettings` bumps it, `editSettings`/
`accountsChanged` change the hidden account order only; `config()` copies
`Accounts.Order`), `handleSettingsGet/Put`, web `app.js` 409 path,
`KeepPass`/`TakePass`. App: `methods.dart`, `_MethodPanel` in
`overview_page.dart`. Android: `CoreService.kt` network callback and
`reportIdentity`, `mobile.go`, `netstate.go`, `method.go` methods.json.

## Findings

### Must fix
1. **The panel still takes back a change made outside it**
   (`app/lib/core/methods.dart` `MethodPreselection.next`) — cause درب
   (app state), felt ظاهر (the Telegram call switch flips back), seam
   ظاهر↔معنا broken, evidence read + test.
   - What this is: on a network, the panel puts on the route that last
     connected there, once, unless the user picked in the panel.
   - Problem: the network was only marked done when a route was put on or a
     pick was made in the panel. Connected on the route the network
     remembers, with no tap in the panel, a change in the Telegram call
     switch or Settings gave another route, not confirmed yet; the next
     status put the remembered route back over it. Cycle 1's test covered
     only the case with a panel pick first.
   - Fix: the network is also done once its remembered route is on, or a
     route works on it (`confirmed` needs a test after the network change,
     so it never carries over from the network before). 4 lines.
   - Test: `a change outside the panel with no pick before is not taken
     back` (failed before the fix: put `auto+h2` back). The old test's lines
     that asserted the buggy behaviour were removed.

### Not findings (checked)
- Cycle 2 fix: a race in progress when WARP alone is picked ends
  (`warp.Via` stopped → `settleRace.over`); a late `besideOn` now undoes
  itself in `configureAPIRelay`. `warpOnlyFallback` needs `warpActive`
  (Mozilla through WARP), which beside never has, so the new condition does
  not stop a wanted WARP through Mozilla.
- `applySettings` rollback after a failed save does not restart an engine
  the new settings stopped: same for every engine stop there, before this
  branch; the next connect starts what the saved settings need.
- `reportIdentity`: API 24 calls with minSdk 24, wrapped in `runCatching`;
  identity cleared by every `Report` and set again after it; no phone
  number, IMSI or Wi-Fi name read.
- Kept pass: one-shot, same Guardian and account, ≥10 min left; a revoked
  one costs at most one failed connect, then `AcquirePass`.

## Seams
- ظاهر↔درب aligned · درب↔معنا aligned · ظاهر↔معنا aligned after fix 1,
  except P1.

## Proposed, not built
- P1, P2 as in cycle 2 (awaiting the user).

Verdict: fixed 1. Lean: nothing more to cut.
Not checked: vendored hev-socks5-tunnel, relay worker, desktop TUN/system
proxy, FxA sign-in in depth.
