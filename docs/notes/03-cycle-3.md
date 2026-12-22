# Cycle 3: what cycle 2 touched

Scope: the files cycle 2 changed, and nothing else.

## What was broken

**B5. `SetLocation` decided what it changed on a stale copy.**
`dashboard_api.go` read `prev := d.config()`, built the new settings from
that copy, and after the save compared `cfg.Proxy != prev.Proxy` to decide
whether to clear the given-up connect's note (`connect_failure`). The
comparison was made outside the lock, on a copy taken before it: a location
another change had already set in the meantime counted as a change by this
call, so the note of a connect that was never given up for a new location was
cleared. Now what this call changed is decided *inside* `changeSettings`, on
the settings the call is applied to.

**B6. An account edit and its save were still two steps.**
`setAccountEnabled` and `setAccountOrder` changed the settings under `mu`
and saved them in a second step, which is B3's shape surviving the cycle-1
pass in the code path the pass had not rewritten yet: a settings change
landing between them was saved over by the older copy (or the edit was saved
over by it).

## What changed

- `daemon.go`: `saveConfig()` is gone, replaced by
  `editSettings(fn func(*config.Config) error) error`, which holds
  `settingsMu`, takes `mu`, runs `fn` on the live settings, releases `mu`,
  and saves. An error from `fn` leaves the settings untouched, so a refused
  account order changes nothing. `setAccountEnabled` and `setAccountOrder`
  are rewritten in that shape (validation and assignment inside `fn`).
- `dashboard_api.go`: `SetLocation` decides `changed` inside its closure.

## Bugs found and fixed

| Bug | File | Fix | Test |
| --- | --- | --- | --- |
| B5 the note of a connect that was not given up got cleared | `dashboard_api.go` | the change is decided on the settings the call saves | `TestSetLocationDecidesOnTheSettingsItSaves` |
| B6 an account edit split across two locks | `daemon.go` | `editSettings`, one write | `TestAccountEditWaitsForASettingsChange` |

Both tests were run against the tree as it stood before this cycle's edits
(`/tmp/c3base`): **both failed**, with

```
an account edit changed the settings while another settings change held the settings lock
the note of a location that did not change became ""
```

and both pass on the fixed tree. That is the before/after evidence for this
cycle.
