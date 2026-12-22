# Trinity method, applied to the connection path and the control panel

This folder holds the cycle notes for the audit-and-fix pass on
`feat/clean-route` (draft PR #87). Notes live here, in `docs/`, never
inside the app or the core.

## The three cycles

1. **Cycle 1, whole connection path.** Read every entry point that can
   start, stop or switch a connection: auto-select, Mozilla, WARP MASQUE,
   WireGuard, the chains on top of them, SNI spoofing, the HTTP/1.1,
   HTTP/2 and HTTP/3 fallbacks, reconnect, and method switching from the
   app. Fix what is broken, with one test per fix.
2. **Cycle 2, only what cycle 1 touched.** Re-read the changed files and
   every caller of them, including callers that live in another package.
   Fix and test.
3. **Cycle 3, only what cycle 2 touched.** Same narrowing rule again.

The point of narrowing is that a fix in cycle 1 is not trusted until its
callers have been read in cycle 2, and cycle 2's own edits get the same
treatment in cycle 3.

## Rules that hold for every cycle

- Read the code before changing it. Nothing is fixed on suspicion.
- Smallest complete change, reuse what is already there.
- Every caller and every test that touches the change is updated with it.
- Validation, error handling and security never get weaker.
- A fix that needs new scope stops and asks instead of growing quietly.
- Test builds are pre-releases only. The Latest release stays `v1.0.38`.

## What "done" means for this pass

`go test ./...` clean, `flutter analyze` clean, `flutter test` clean,
connect time per method measured before and after, and a real-phone script
that Alireza can run himself on the Samsung. The tag and the release stay
his to trigger.
