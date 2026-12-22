# Test plan, and the script for the Samsung

Everything in this file is meant to be run by hand on the phone. The build
under test is the pre-release of `1.0.38+294` (never the Latest release).

## What is already covered without the phone

- `go test ./...`, `go vet ./...` and `go test -race ./internal/service/`:
  the settings writes, the engine lifetime, the listeners and the WARP paths.
- `flutter analyze` and `flutter test`: the Quick Control Panel, including
  one row on a 360 px screen in English and Persian, no wrapped label, and a
  single tap per method selecting and connecting it.
- `method_timing_test.go` with `AROPL_TIMING_ROUNDS` set: the local part of a
  connect, per route (numbers in `04-final-review.md`).

## What only the phone can show

A real Mozilla session, the WARP engine, a real mobile network, the app's own
tap-to-screen time, and a reconnect after the phone changes network.

### Before the script

1. Install the pre-release APK (arm64-v8a) over the current app.
2. Note the phone's network (Wi-Fi or the SIM), so runs can be compared.
3. Have one account in the app, and the panel in view (the home page).

### Script: the panel (Task B)

1. Look at the panel row: Auto, Mozilla, WARP, WireGuard, in that order, one
   row, and **no name on two lines**. WireGuard's last letter on the same
   line as its first: `WireGuard`.
2. Turn the phone's language to English: the four names stay in English.
   Turn it to فارسی: the four names *still* read Auto, Mozilla, WARP,
   WireGuard, and no name has the word "direct".
3. Tap Mozilla once. It must both select and connect on that one tap (the
   row's pill moves and the state goes to connecting/connected) with no
   second confirmation.
4. Tap WARP once: the confirmation it asks for is the same one tap the app's
   WARP mode asks for. Confirm, and WARP alone must come up.
5. Tap WireGuard once: it connects, and no option box appears under the row
   (WireGuard has no options).
6. Tap Auto, then check the box under the row: HTTP/1.1 (TLS), HTTP/2 (TCP),
   HTTP/3 (QUIC), Sni spoofing. Tap Mozilla: Mozilla through WARP, Mozilla
   through WireGuard. Tap WARP: WARP through Mozilla, Foreign WARP exit
   (gool). No empty space above or below the box, and nothing cut off.
7. Choose WireGuard, then close and reopen the app: it comes back on
   WireGuard, not on Auto (the app must not override the choice by hand).

### Script: connect and reconnect

For each of Auto, Mozilla, WARP and WireGuard:

1. Note the time from the tap to the "connected" state (a second hand or the
   app's own status line is enough).
2. Turn the phone's Wi-Fi off (so it moves to the SIM) and watch the
   reconnect: it must come back without the app being restarted, and the
   state must not sit on "connected" while nothing works.
3. Turn Wi-Fi back on and repeat.
4. Then, without restarting the app, switch method (Auto → WireGuard →
   Auto) and check the same figures, and that the app never shows the old
   method's state as current.

Expected: each connect/reconnect is a few seconds; what matters most for the
pass is that none of them needs a second tap, a second confirmation or an
app restart, and that a choice made by hand is not overridden.

### Script: what must not happen

1. No second engine: the phone's battery/network use while idle must not show
   a second connection being kept alive after a method switch.
2. No stuck port: after ten method switches, connecting still works (a leaked
   local port would not show here, but the port the app listens on must not
   stop answering).
3. No prompt or screen change after a reconnection the user did not ask for.

## What to report back

- Per-method connect times (tap to connected), before and after the switch.
- Where a reconnect needed more than one attempt, and the phone network it
  was on.
- Any label that wrapped, any box that had empty space, and any place the
  panel showed the wrong method.

## Still yours to do

The tag (`v1.0.38-b294`) and the release: build the draft, then publish it
with `draft=false`, `prerelease=true`, `make_latest=false`, and check that it
carries 4 APKs plus `SHA256SUMS.txt` and its `.sig`, and that the Latest
release is still `v1.0.38`.
