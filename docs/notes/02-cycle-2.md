# Cycle 2: what cycle 1 touched, and its callers

Scope: only the files cycle 1 changed (`daemon.go`, `method.go`,
`dashboard_api.go`, `dashboard.go`) and every caller of the settings writes,
including callers in another package.

## Callers read

- `mobile/mobile.go` (`config.Save` once at mobile startup): single-threaded
  before any engine runs, so it is not a writer that needs the lock.
- `paths.go` (`OpenAccounts` at startup): same, before `Run`.
- `internal/service/*` writers of `d.cfg`: `config()` (a clone),
  `accountsChanged`, `changeSettings` / `updateSettings` /
  `editSettings`, and `applySettings`'s single `d.cfg = next`. Re-read after
  the fix, every mutation is inside one of those, and each takes
  `settingsMu` (then `mu`), so no reader can see half a write.
- `handleStatus` / `StatusView` and the app's paths in `dashboard_api.go`:
  read through `d.config()` (a deep clone, including the account order),
  unchanged.

## What was broken

**B3. An account write could be written over, or write over another
change.** `setAccountEnabled` changed the settings under `mu`, released it,
then called `saveConfig()`: between the two, another settings change could
read the changed settings, change its own thing and save, and the account
save then wrote the *older* copy it had read before the other change. Same
shape for `setAccountOrder` (validation, then assignment, then a save).

**B4. Two writers with two locks, in the other order.** A caller that read
`d.config()` and then called a save held nothing across the pair, which is
the same lost-update shape as B1, one layer out.

## What changed

- `daemon.go`: the account writers use the one settings write.
  `setAccountEnabled` edits inside `changeSettings`-style code, so the edit
  and its save cannot be split.
- The callers named above now edit through `changeSettings` (or, in cycle 3,
  `editSettings`), never through a copy plus a later save.

## Bugs found and fixed

| Bug | File | Fix | Test |
| --- | --- | --- | --- |
| B3 an account change and a settings change could overwrite each other | `daemon.go` | the account edit and its save are one settings write | `TestAccountSaveKeepsASettingsChange` |
| B4 a caller holding no lock across read and save | `daemon.go`, `dashboard_api.go` | `changeSettings` for every such caller | the same tests as cycle 1 |

## Honest note

`TestAccountSaveKeepsASettingsChange` reproduces the *shape* rather than a
failure: an account add and a location set at once did not lose the location
in the sampled runs (0 of 25 in these settings, 0 of 500 with a longer loop)
because the account path's window is narrow. The fix stands on the code
shape, not on a reproduced failure, and the test does fail if the save is
moved back outside the lock (checked by hand).
