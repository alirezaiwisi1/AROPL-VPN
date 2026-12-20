# Smart Route and SNI spoofing: implementation specification

Target repository: `alirezaiwisi1/AROPL-VPN` (GPL-3.0), commit `425096d`.
Read `PROTOCOLS.md` in this folder first. It gives the evidence and the line numbers for every existing behaviour named here.

This document is a specification. No application code is changed by it. A different model implements it.
Write code, identifiers and commit messages in English. Keep the GPL-3.0 and MPL-2.0 notices (see §3.6).

---

## 0. Summary of the design

Two features, three new Go packages, one Android callback, one settings panel.

```
core/internal/tlsdecoy/     the SNI spoof layer (one wrapper, used by every TCP/TLS dial)
core/internal/netfinger/    network identity: MCC/MNC, Wi-Fi class, IPv4/IPv6
core/internal/smartroute/   probe ladder, scoring, memory, failover state machine
```

Smart Route is a supervisor. It owns one decision: **which candidate carries the traffic now**. A candidate is `transport + technique`:

| Candidate | Transport | Technique | Code path today |
| --- | --- | --- | --- |
| `mozilla-h2` | Mozilla HTTP/2 | none | exists |
| `mozilla-h2-decoy` | Mozilla HTTP/2 | SNI spoof | new layer |
| `mozilla-h1` | Mozilla HTTP/1.1 | none | exists |
| `mozilla-h1-decoy` | Mozilla HTTP/1.1 | SNI spoof | new layer |
| `mozilla-h2-split` | Mozilla HTTP/2 | `hello_split` | exists |
| `warp-masque-h2` | WARP MASQUE H2 | none | exists (`evasion.Tunnels` "plain") |
| `warp-masque-h2-frag` | WARP MASQUE H2 | `--fragment` | exists |
| `warp-masque-h2-sni` | WARP MASQUE H2 | `--masque-sni` | exists |
| `warp-gool` | WARP-in-WARP | gool | exists (`warp_gool`) |
| `warp-through-mozilla` | Mozilla H2 + WARP inside | none | exists (`warp_path mozilla`) |
| `warp-wg` | WARP WireGuard (`--wg`) | none | exists (`network.warp_protocol: wg`) |
| `warp-wg-mozilla` | Mozilla HTTP/2 inside WARP WireGuard | none | exists (WireGuard engine as Mozilla's upstream) |

`warp-wg` and `warp-wg-mozilla` sit in the `cell:43235` ladder only, right after `mozilla-h2` and `mozilla-h2-decoy`. The pinned Aether v2.5.0 binary's `--help` lists `--wg` (checked), and the user reports WireGuard connects on Irancell; no device test by us yet (PROTOCOLS.md §3.3).

---

## 1. Item 1 — Network fingerprint

### 1.1 What must be known

| Field | Source | Where |
| --- | --- | --- |
| `Kind` | cellular, wifi, ethernet, vpn, unknown | Android `ConnectivityManager` (Kotlin), `netstate` on desktop |
| `MCC`, `MNC` | `TelephonyManager.networkOperator` (5 digits) | Kotlin only: Go has no telephony API |
| `OperatorName` | cosmetic, for the UI line | Kotlin (`TelephonyManager.networkOperatorName`) |
| `LocalPrefix4` | the default route's IPv4 /24 | `netstate.RouteIdentity` (`core/internal/netstate`) |
| `IPv6` | whether a global IPv6 address exists and a SYN-ACK came back | `netcheck` (`core/internal/netcheck`) |
| `Key` | the memory key (see 1.3) | computed in Go |

### 1.2 Android → core callback

The core cannot read MCC/MNC. Add one method to the gomobile surface.

**File:** `core/mobile/mobile.go`
**Add** (next to `networkChanged`, which already exists):

```go
// SetNetworkIdentity tells the core about the phone's network: "cellular",
// "wifi", "ethernet" or "" (unknown), the 5-digit MCC+MNC ("43235" for
// Irancell, "" when unknown), and the display name of the operator ("" when
// unknown). The Kotlin side calls it before Mobile.connect and on every
// network change.
func SetNetworkIdentity(kind, mccmnc, operator string)
func NetworkIdentity() (kind, mccmnc, operator string) // for the dashboard
```

The value is kept in an `atomic.Pointer[netfinger.Identity]`; it never touches the network and never leaves the process.

**File:** `app/android/app/src/main/kotlin/com/arman/firefoxvpn/CoreService.kt`
**Where:** inside `watchNetwork()`, next to the existing `mobile.Mobile.networkChanged(available)` call.
**Add** a private function `reportIdentity(caps: NetworkCapabilities)`:

```kotlin
private fun reportIdentity(caps: NetworkCapabilities) {
    val kind = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
        else -> ""
    }
    var mccmnc = ""
    var name = ""
    if (kind == "cellular") {
        val tm = getSystemService(TelephonyManager::class.java)
        mccmnc = tm?.networkOperator.orEmpty()
        name = tm?.networkOperatorName.orEmpty()
        // A SIM may be absent or the network may be a roaming one; both give "".
    }
    mobile.Mobile.setNetworkIdentity(kind, mccmnc, name)
}
```

Call it from `onCapabilitiesChanged` (after `hasPublicInternet`) and from `onLost` with `("", "", "")`.
No new Android permission: `networkOperator` needs none. Do **not** read IMEI, IMSI or the phone number.

### 1.3 The memory key

**File:** `core/internal/netfinger/netfinger.go`

```go
// Identity is the network as the client sees it. It is device-local.
type Identity struct {
    Kind     string // cellular, wifi, ethernet, unknown
    MCCMNC   string // 5 digits, cellular only
    Operator string // display only
    Local24  netip.Prefix // default route's IPv4 /24, zero when unknown
}

// Key is the key the memory and the probe ladder use.
//
//   cellular with MCC/MNC  -> "cell:43235"
//   cellular without       -> "cell:?"
//   wifi/ethernet          -> "wifi:198.51.100."  (the /24 of the default route; no SSID, no MAC)
//   nothing known          -> "unknown"
//
// MCC/MNC tells the operator, and Iran's MNC ranges are stable: 43235 Irancell,
// 43211 MCI, 43220 RighTel, 43214 TCI. The Wi-Fi key is the /24 because it tells
// "this network" apart from another without storing an SSID or a MAC; it is not
// an ISP identity, and the spec does not pretend it is.
func Key(id Identity) string
```

Rules:

- Do **not** call an external IP/ASN service by default. The user asked for privacy: nothing personal leaves the device. An ASN lookup is an HTTP request that reveals the user's address to a third party.
- An ASN class is optional ( `network.smart_route_asn`, default **off**): when on, the core asks Cloudflare's `https://www.cloudflare.com/cdn-cgi/trace` once per network change through the **current tunnel** (so only Cloudflare sees it, which already carries the traffic), reads `loc` only, and appends `:cc` to the key. It does **not** read or store the IP.
- Store the key, never the SSID, MAC, IMEI, IMSI or phone number.

### 1.4 IPv6 availability

`netcheck` already probes reachability. Add one function there:

```go
// IPv6Usable reports whether a global IPv6 address is present AND a TCP
// connection to 2606:4700:4700::1111:443 completed within d. It is cached
// for the network key for 10 minutes.
func IPv6Usable(ctx context.Context, d time.Duration) bool
```

Timeout `d = 1500 * time.Millisecond`. A negative answer removes `warp-masque-h2-*` IPv6 ways and `-6` from the ladder.

### 1.5 Acceptance criteria (item 1)

1. With a SIM in an Irancell phone, `GET /api/status` shows `"network": "cell:43235"`.
2. With the SIM removed and Wi-Fi on, the key is `wifi:<first three octets>.`, and no MCC/MNC string appears anywhere in the logs.
3. No new Android permission is declared in `AndroidManifest.xml`. `git diff --stat` on the manifest is empty.
4. A grep of the data folder after a session finds no IMSI, IMEI, MAC address, SSID or IP address in `smart-route.json`.

---

## 2. Item 2 — The probe ladder

### 2.1 Definition

```go
// Candidate is one transport plus one technique.
type Candidate struct {
    ID        string        // "mozilla-h2-decoy"
    Transport string        // "h2", "h1", "h3", "warp-masque", "warp-gool", "warp-mozilla"
    Technique string        // "none", "decoy", "split", "fragment", "masque-sni", "gool"
    Params    map[string]string // e.g. {"fake_sni": "chatgpt.com"}
    UDP       bool          // the path can carry UDP to arbitrary ports
    Cost      int           // 0 = cheap, 1 = one handshake per tunnel, 2 = engine start
}
```

### 2.2 Per-operator default table

This is the *order* the ladder tries, and the reason. It is data, in one file, so a device test can change it without touching logic.

**File:** `core/internal/smartroute/ladder.go`

```go
// ladders are the default candidates per operator key prefix, first try first.
// The reason strings are shown in the UI line "Route: ..." (item 8).
var ladders = []struct {
    Key    string   // prefix of netfinger.Key
    Order  []string // candidate IDs
    Why    string
}{
    // Irancell / MTN. Reports say classic WireGuard and unknown UDP are
    // dropped, and that a second, low-TTL hello is what passes their SNI
    // filter. The HTTPS path of Mozilla is reached first, and the spoof sits
    // directly behind it, because a spoof costs one extra write, not a new
    // connection.
    {"cell:43235", []string{
        "mozilla-h2", "mozilla-h2-decoy", "mozilla-h2-split",
        "mozilla-h1", "mozilla-h1-decoy",
        "warp-masque-h2", "warp-masque-h2-frag", "warp-masque-h2-sni",
        "warp-through-mozilla", "warp-gool",
    }, "plain HTTPS first; the spoof fixes an SNI filter; WARP last because its gateways are often blocked"},
    // MCI / Hamrah-e Aval. The project's own comment says Mozilla gets
    // through where WARP's gateways do not (warp_beside.go comment), so the
    // Mozilla paths come first and WARP through Mozilla is the UDP rescue.
    {"cell:43211", []string{
        "mozilla-h2", "mozilla-h2-decoy", "mozilla-h2-split", "mozilla-h1",
        "warp-through-mozilla", "warp-masque-h2-frag", "warp-masque-h2",
    }, "Mozilla answers here; WARP only inside it"},
    // RighTel.
    {"cell:43220", []string{
        "mozilla-h2", "mozilla-h2-decoy", "warp-masque-h2", "warp-masque-h2-frag",
        "mozilla-h1", "warp-through-mozilla",
    }, "Mozilla first, WARP directly next (fewer reports of blocking than the two big operators)"},
    // TCI / Mokhaberat and fixed lines (ADSL, fiber, Shatel).
    {"cell:43214", []string{
        "mozilla-h2", "mozilla-h1", "mozilla-h2-decoy", "warp-masque-h2",
        "warp-masque-h2-frag", "warp-through-mozilla",
    }, "fixed networks cut long connections more than they filter names"},
    {"wifi:", []string{
        "mozilla-h2", "mozilla-h1", "mozilla-h2-decoy", "warp-masque-h2-frag",
        "warp-masque-h2", "warp-through-mozilla",
    }, "an unknown fixed network: try the cheapest paths first"},
    {"", []string{
        "mozilla-h2", "mozilla-h2-decoy", "mozilla-h1", "warp-masque-h2-frag",
        "warp-masque-h2", "warp-through-mozilla",
    }, "unknown network"},
}
```

Rules for the table:

- A candidate whose transport is not compiled or configured is skipped silently (`warp.Available()` for WARP, `network.warp_enabled` for WARP).
- `mozilla-h3` is **never** in a default ladder. QUIC is throttled or dropped in Iran (PROTOCOLS.md §6). It stays available as a manual choice.
- `warp-wg` is **not** in any ladder until PROTOCOLS.md §3.3 is answered by a device test.
- The table order is a *default*. The memory (§4) puts the remembered winner in front.

### 2.3 Parallel, bounded probes

```go
// Probe is one candidate test.
type Probe struct {
    Candidate Candidate
    Timeout   time.Duration // 2500ms, per candidate
    Parallel  int           // 3, at once
    Ladder    time.Duration // 10s, the whole ladder
}

type Result struct {
    Candidate Candidate
    OK        bool
    Latency   time.Duration // time to the first byte of the test URL
    Err       error         // nil when OK
    ProbedAt  time.Time
}
```

Algorithm (`core/internal/smartroute/probe.go`, `func (s *SmartRoute) runLadder`):

1. Take the ordered candidate list. Cut it to `MaxProbes = 6` (a ladder of 6, 3 at a time, 2.5 s each, fits 10 s).
2. Start the first 3 with a 2.5 s context each.
3. On the **first success**, cancel the others and return it. The later ones are not tried: they cost quota and time.
4. On a failure, start the next candidate at once (do not wait for the batch).
5. Stop at `Ladder = 10s` wall clock, or when a design problem returns (see 2.4), or when the list is done. Return the fastest success seen, or an error with the per-candidate errors joined.
6. Never run two ladders at once: a mutex and a generation counter, like `warpRaceGen` (`core/internal/service/warp_beside.go:87`).

### 2.4 "Success" means a real request through the tunnel

A probe must not stop at "TLS handshake completed". A Fastly gateway can complete a handshake and then carry nothing — the code already knows that case and calls it a stall (`core/internal/proxy/edge.go:310`).

```go
const (
    probeURL       = "https://www.cloudflare.com/cdn-cgi/trace"
    probeBodyMust  = "ip="
    probeTimeout   = 2500 * time.Millisecond
    probeLadderMax = 10 * time.Second
    probeParallel  = 3
    probeMaxCount  = 6
)
```

A probe passes when: the candidate's session opens, an HTTP GET to `probeURL` returns 200, and the body contains `probeBodyMust` within the timeout. Anything less is a failure.

The probe opens a **short session** through the same constructors the real engine uses (`proxy.NewController` with a `ControllerConfig` whose only purpose is one tunnel; or `proxy.dialH2ProxySession` for a bare check). Prefer the smallest thing that exercises the chosen technique:

- `mozilla-h2*`: `dialH2ProxySessionContext` + one tunnel to `probeURL`'s host:443 + GET.
- `mozilla-h1*`: `newH1ProxySession` + the same.
- `warp-*`: start the engine if it is not running (`warp.Engine.StartWith`), wait `warp.Ready()` with a 2.5 s cap, then one SOCKS5 GET through its port (`socksDial`, already in `core/internal/service/warp.go`).
- `warp-through-mozilla`: start `warp.Via` through `mozillaProxy()` and wait for ready; this is slow (seconds), so its probe timeout is **6 s** and it never shares the 10 s ladder with other WARP probes. Put it in a **second round** that runs only if the first round failed.

### 2.5 Error cases

| Case | Behaviour |
| --- | --- |
| Network vanishes mid-ladder | Cancel all, return `ErrNoNetwork`, keep the last known state (do not switch) |
| Every candidate fails | `StateFailed`, reason `no_route`; the normal engine retry rules still apply; retry the ladder after `ladderRetry = 30s` with a doubling to 5 min |
| One candidate fails with a 451/403 from Mozilla (region) | Not the path's fault: skip it, try the next, and set `FailureRegion` for the UI |
| Quota exhausted | Abort the ladder, `FailureQuota`; a new path does not create quota |
| Two candidates succeed | The one with the lower latency wins; a tie goes to the earlier one in the ladder |

### 2.6 Acceptance criteria (item 2)

1. With a fake transport registry (`core/internal/smartroute/fake_test.go`) where only candidate 4 succeeds, the ladder returns candidate 4 and its latency, and starts no more than `probeMaxCount` probes.
2. The whole ladder returns in ≤ 10 s with a fake clock, and in ≤ 10 s + 100 ms with a real clock.
3. A candidate that completes TLS and then sends nothing is a failure (`TestProbeNeedsARealResponse`).
4. No two ladders run at once (`go test -race` with two calls).

---

## 3. Item 3 — SNI spoofing integration

### 3.1 Where it goes: one layer, under every TCP/TLS dial

Every Mozilla TCP/TLS dial in the core goes through **one** function: `handshakeAt` in `core/internal/proxy/upstream_tls.go` (called by `upstreamHandshake`, used by `dialUpstreamTLSOnce`, used by h2 and h1). That is the only place to add the wrapper.

**File:** `core/internal/proxy/upstream_tls.go`
**Change** `handshakeAt`, after `dialed, err = dialUpstream(...)` / `resolver.Dial(...)` and before `newWatchedConn(hellosplit.Wrap(dialed))`:

```go
if w := tlsdecoy.Wrap(dialed, name); w != nil {
    dialed = w
}
```

`tlsdecoy.Wrap` returns `nil` when the layer is off or the platform cannot do it, so one line, no branches in the transports. Nothing is copied per transport: h2, h1, the spare edges and the relay dial all inherit it.

### 3.2 The package

**File:** `core/internal/tlsdecoy/tlsdecoy.go` (new)

```go
// Package tlsdecoy sends a fake TLS ClientHello before the real one, on the
// same TCP connection, so a filter that reads the server name allows the
// flow and the server still gets the real name. Ported from PattNG's
// Decoy222 (patterniha/xray-core transport/internet/decoy), MPL-2.0; see the
// file headers.
package tlsdecoy

// Mode is network.sni_spoof.
type Mode string

const (
    ModeOff  Mode = "off"
    ModeAuto Mode = "auto" // Smart Route decides (default)
    ModeOn   Mode = "on"   // every TCP/TLS dial
)

// Config is what the layer needs; all of it comes from config.json.
type Config struct {
    Mode     Mode
    Names    []string // fake SNIs, tried in order, rotated per dial
    Method   string   // "hellostart" (default) | "clienthello" | "fullhello" | "hostname"
    Drop     string   // "auto" (default) | "ipopt" | a decimal TTL "1".."255" | "md5"
    Strict   bool     // false: send unchanged when the decoy cannot go
    MaxNames int      // 3
}

// Wrap returns c wrapped so its first write goes out with a decoy first.
// nil when the layer is off, the platform has no support, or name is an IP.
func Wrap(c net.Conn, name string) net.Conn

// Set installs the config for connections opened from now on.
func Set(cfg Config)

// Current returns the config in force.
func Current() Config

// Available reports whether this build and OS can send a decoy (linux, android).
func Available() bool
```

**Files:** `core/internal/tlsdecoy/decoy_linux.go` (the port), `decoy_other.go` (returns `nil`), `hops.go` (hop cache), `hello.go` (decoy ClientHello and the plan builder).

### 3.3 What to port, and what to leave

Decision: **port the minimum into `core/internal/tlsdecoy`.** Do not add the Xray fork as a submodule. Do not vendor PattNG.

| Copy | Leave out |
| --- | --- |
| `buildDecoyPlan` and the helpers it needs (`sniSpan`, `helloExtensions`, `fakeSNIDecoy`, `tlsRecordSplit`, `growHello`, `smallHello`, `freshHello`, `freshSpans`, `refreshed`, `secondHelloAt`) — from `patterniha/xray-core transport/internet/decoy/decoy.go:465` and its helpers | The `oob` and `ttl` dialMode families (`oob` urgent byte, per-write TTL). They are a different, older technique and Smart Route does not use them. |
| `conn_linux.go`: `newDecoyConn`, `Write`, `spoof`, `unchanged`, `decoySend`, `newDecoyBuffer`, `sendFile`, `spliceDecoy`, `waitSent`, `waitUnsent`, `withDrop`, `apply`, `restore`, `measureHop`, `pollHop`, `watchDecoy`, `verdict`, `Read`, `reportReached` | The Xray `errors.Log*` calls: replace them with `logx.Debug` / `logx.Warn` (same package conventions as the rest of the core). |
| `hops.go`: `ttlCache`, `decoyTTL`, `reached`, `failed`, `optionsReached`, `optionsWork`, `worked`, `netOf`, `ttlKey` | The `hex` method (a raw-bytes decoy): no use case here, and it removes the hex parser. |
| `decoy.go`: `Parse` (trimmed to the methods kept), `ValidName` | The MD5 drop mode if `TCP_MD5SIG` is not reachable through `golang.org/x/sys/unix` on Android; check before porting, otherwise keep only `auto`/`ipopt`/TTL. |

**Why port, not submodule:**

| Reason | Detail |
| --- | --- |
| Size | The needed code is about 1 500 lines of Go plus tests. The Xray fork is a whole VPN core (≈ 1 216 files) and a second Go module; adding it to `core/go.mod` for 1 500 lines is disproportionate. |
| Shape mismatch | The Xray code hangs off `sockopt.dialMode` inside Xray's dialer. AROPL has no Xray, no config tree and no `sockopt`; the port replaces the option parser with `tlsdecoy.Set` and keeps the socket half. |
| Maintenance | The decoy code changes with PattNG's Xray fork, not with Xray. A submodule pin would freeze a whole core and hide the delta; a small copy makes the delta visible and reviewable, and the file headers say where it came from. |
| Build | `gomobile bind` already has trouble with a second module (see the comment at `.github/workflows/build.yml:204-221` about gomobile's temporary module). Keeping one module is a real constraint. |
| Licence | Xray is MPL-2.0, AROPL is GPL-3.0. Copying MPL-2.0 files into a GPL-3.0 work is allowed; keep the file headers and the licence text in `core/internal/tlsdecoy/LICENSE-MPL-2.0` and the credit "SNI spoofing: parsa222, via patterniha/xray-core" at the top of each copied file. |
| The alternative that was rejected | A git submodule of `patterniha/xray-core`: adds a build step, a second go.sum, and an MPL-2.0 tree inside the GPL repo, for code that is reached from one function. |

### 3.4 Settings

**File:** `core/internal/config/config.go`, in `type Network struct` (next to `HelloSplit`, line 336):

```go
// SNISpoof is network.sni_spoof: "off", "on", or "auto" (empty too: Auto,
// Smart Route decides; see internal/smartroute).
SNISpoof string `json:"sni_spoof,omitempty"`
// SNISpoofNames are the fake server names, tried in order and rotated, one
// per dial: a name the network lets through, such as chatgpt.com.
// Default: DefaultSNISpoofNames.
SNISpoofNames []string `json:"sni_spoof_names,omitempty"`
// SNISpoofMethod is "hellostart" (default; the ClientHello up to its name,
// renamed), "clienthello" (a small separate hello) or "hostname" (the name
// bytes only).
SNISpoofMethod string `json:"sni_spoof_method,omitempty"`
// SNISpoofTTL is the TTL the decoy is sent with: 0 = measure per server
// ("auto"); 1..255 = fixed.
SNISpoofTTL int `json:"sni_spoof_ttl,omitempty"`
```

Defaults, in `Default()` (`config.go:418`) and in the loader:

```go
SNISpoof:      "", // Auto
SNISpoofNames: append([]string(nil), DefaultSNISpoofNames...),
SNISpoofMethod: "hellostart",
SNISpoofTTL:    0,
```

```go
// DefaultSNISpoofNames are the names the built-in list uses, in order. A name
// must be one the network lets through and that is not the target's own: the
// decoy never reaches the server, but the filter must see a name it accepts.
var DefaultSNISpoofNames = []string{"chatgpt.com", "www.chess.com"}
```

Validation, in `Validate`:

- `SNISpoof` ∈ {"", "auto", "on", "off"}; else `network.sni_spoof: %q is not auto, on, or off`.
- Every name: `evasion.ValidSNI` (already exists, `core/internal/evasion/evasion.go:186`) and not an IP; else `network.sni_spoof_names: %q is not a host name`.
- At most `MaxSNISpoofNames = 3`.
- `SNISpoofMethod` ∈ {"", "hellostart", "clienthello", "hostname"}.
- `SNISpoofTTL` 0..255.

Apply it in the same place as the other network knobs: `configureAPIRelay` in `core/internal/service/network.go:78` (it already calls `hellosplit.Set` there). Add:

```go
tlsdecoy.Set(tlsdecoy.Config{
    Mode:   tlsdecoy.Mode(cfg.SNISpoof),
    Names:  cfg.SNISpoofNames,
    Method: cfg.SNISpoofMethod,
    Drop:   ttlOrAuto(cfg.SNISpoofTTL),
})
```

### 3.5 How the fake SNI is chosen, and how Smart Route enables it

- The list is `SNISpoofNames`, default `chatgpt.com, www.chess.com`. They come from two places: the project's own WARP ladder already uses `chatgpt.com` (PROTOCOLS.md §3.4), and PattNG ships `www.chess.com` as the default MASQUE SNI ( `AppConfig.kt:230` in PattNG). Both are read as "names Iranian filters let through"; that is **[assumed]** from upstream, not measured here.
- **Rotation:** per dial, take `Names[dialIndex % len(Names)]`. A per-process counter, atomic. Not per connection at random, so a test is repeatable.
- **Learning:** if a full ladder with `-decoy` fails and the same candidate without `decoy` succeeds, the name that was used is moved to the end of the list and the next name is tried first on the next ladder. Store this in the memory file (§4).
- **When Smart Route turns it on** ( `Mode == Auto` ):
  1. If the remembered winner for this key has technique `decoy`, use it from the start.
  2. Else, run the plain candidate first. If it fails, run `*-decoy` at once.
  3. If the plain candidate succeeds but its latency is worse than `decoySlow = 1500ms` above the best previous latency for this key, run the `-decoy` candidate once and keep the faster.
  4. With `Mode == On`, the decoy is used for every TCP/TLS dial and the plain candidates are skipped.
  5. With `Mode == Off`, the decoy is never used, and Smart Route does not put `-decoy` in the ladder.
- **Conflict with `hello_split`:** they cannot both run (PROTOCOLS.md §8.3). If `network.hello_split` is not `off`/`auto` and the decoy is on, log one warning and let the **decoy** win (it is the stronger technique). `hellosplit.Wrap` then returns the connection unchanged.

### 3.6 Licence notices to keep

- New files start with:

```go
// Copyright (c) 2026 parsa222 and the PattNG contributors.
// Ported from patterniha/xray-core transport/internet/decoy (MPL-2.0).
// This file is distributed under the Mozilla Public License 2.0; see
// LICENSE-MPL-2.0 in this folder. Source: https://github.com/patterniha/xray-core
```

- Put the MPL-2.0 text in `core/internal/tlsdecoy/LICENSE-MPL-2.0`.
- Add one line to the repository's licence notes (`README.md` "Licence" section, or `docs/`): "SNI spoofing (core/internal/tlsdecoy) is ported from patterniha/xray-core (MPL-2.0), by parsa222."
- Do not remove PattNG's or Xray's copyright lines from any copied block.

### 3.7 Interface with the transports

```go
// in core/internal/proxy/upstream_tls.go, handshakeAt:
raw := newWatchedConn(hellosplit.Wrap(tlsdecoy.Wrap(dialed, name)))
```

Order matters: `tlsdecoy` sits **closest to the socket** (it must see the ClientHello before uTLS's writes are split), and `hellosplit` above it. When the decoy is active, `hellosplit` is a no-op (it can be left in place; both inspect the same first write and the decoy path returns the connection unchanged from `Wrap` when the split mode is a manual one).

`watchedConn` stays where it is: it only counts bytes, and the swap keeps the byte count (`spoof` returns `len(p)`).

### 3.8 Acceptance criteria (item 3)

1. `tlsdecoy.Available()` is true on Android and Linux, false on Windows and macOS (no port there yet), and `Wrap` returns `nil` there: no build break.
2. A unit test with a real loopback socket shows: the first bytes on the wire are the decoy ClientHello with the fake SNI, the retransmission (or the second write) carries the real ClientHello with the real SNI, and the total length is unchanged.
3. With `Mode = on` and an impossible decoy (name longer than the real one and `strict`), the connection is closed, not sent unchanged.
4. `network.sni_spoof = "on"` + `network.hello_split = "sni"` logs one warning and only the decoy runs.
5. `go build` of `core/` passes on linux, darwin and windows (the `_other.go` stub).

---

## 4. Item 4 — Memory and scoring

### 4.1 Types

**File:** `core/internal/smartroute/memory.go`

```go
// Entry is what the device learned about one candidate on one network.
type Entry struct {
    ID        string        `json:"id"`
    Wins      int           `json:"wins"`
    Fails     int           `json:"fails"`
    LatencyMS int64         `json:"latency_ms"` // EWMA of the probe latency
    LastOK    time.Time     `json:"last_ok"`
    LastFail  time.Time     `json:"last_fail"`
    FakeSNI   string        `json:"fake_sni,omitempty"` // the name that worked, for a decoy entry
}

// Network is the memory for one key.
type Network struct {
    Key        string    `json:"key"`
    Winner     string    `json:"winner"`      // candidate ID
    WinnerUDP  string    `json:"winner_udp"`  // candidate ID for UDP, "" = same as Winner
    Since      time.Time `json:"since"`       // when Winner was set
    Entries    []Entry   `json:"entries"`
    UpdatedAt  time.Time `json:"updated_at"`
}

// Memory is the whole file, data/smart-route.json (0600, atomic write).
type Memory struct {
    Version  int       `json:"version"` // 1
    Networks []Network `json:"networks"`
}
```

### 4.2 Scoring

```go
// score is the order a remembered candidate gets in the ladder. Higher first.
//
//   score = successRate*1000 + min(2000, 100000/latencyMS) - 300*recentFails
//
// A candidate with no history scores 0, so the ladder's own order decides.
func score(e Entry, now time.Time) int
```

- `successRate = Wins / (Wins + Fails)`, with `Wins + Fails == 0` → `0`.
- `recentFails` counts `Fails` whose `LastFail` is within `15 * time.Minute`.
- The remembered `Winner` gets **+5000**: it is tried first unless it is stale.

### 4.3 Rules

| Rule | Value | Constant |
| --- | --- | --- |
| Try the winner first | one probe, then the ladder if it fails | – |
| Winner is trusted while | `Wins >= 2` and the last success is younger than 6 h | `winnerTrust = 6h` |
| Entry expires | `LastOK` older than 7 days | `entryTTL = 7 * 24h` |
| A winner is dropped | 2 consecutive failures, or 3 within 10 min | `winnerDropFails = 2`, `winnerDropWindow = 10min` |
| Latency EWMA | `new = old*0.7 + sample*0.3` | `ewma = 0.3` |
| File bound | keep the newest 40 networks; forget the oldest `UpdatedAt` | `maxNetworks = 40` |
| Write | on every winner change and at most once a minute | `saveEvery = 1min` |

### 4.4 Where it plugs in

**File:** `core/internal/service/warp.go`, `connectWithWarp` (line 199) — it already is the one place that decides "direct or WARP". Smart Route **wraps** it, it does not replace the failover rules:

```go
// in Daemon.wake / connectEngine, before the normal connect:
if s.smartRoute != nil && s.smartRoute.Enabled() {
    if c, err := s.smartRoute.Choose(ctx, d.operator(ctx).key); err == nil {
        return c, nil // a controller already built on the chosen candidate
    }
    // fall through to the existing path on error
}
```

`Choose` builds a controller with `proxy.NewController` and the chosen `ControllerConfig`; the existing `ServerFailover`, quota and renewal machines keep working unchanged.

### 4.5 Acceptance criteria (item 4)

1. A memory with a winner that still has `Wins >= 2` and a recent success is tried first, in one probe (`TestWinnerFirst`).
2. After `winnerDropFails` failures in a row the winner is no longer tried, and the ladder order decides.
3. The file has mode 0600, is written atomically, and a corrupt file is ignored with a warning, not a crash.
4. A key with no memory (a new SIM) uses the ladder table.

---

## 5. Item 5 — Live failover and anti-flapping

### 5.1 Dead-tunnel detection

Reuse what exists; do not invent a second heartbeat:

| Signal | Source | Meaning |
| --- | --- | --- |
| `IsAlive() == false` | `h2ProxySession.IsAlive` (keepalive misses, GOAWAY) | the session is dead |
| `sessionLoss` report | `core/internal/proxy/connloss.go` | a loss line was logged |
| 2 probe failures within 30 s | Smart Route | the path fails a real request twice |
| The engine's `Ready()` is false for `warpResetGrace = 60s` | `warp.Engine.NotReadyFor` | WARP's tunnel is gone |

### 5.2 Switch

When dead:

1. Mark the current candidate failed in the memory.
2. Pick the next candidate: the winner (if different), else the ladder order after the current one.
3. Switch **without dropping the client's connection**: the core already closes tunnels on a dead session and retries them on a new session (`upstream_h2.go` keepalive comment); the switch must reuse that path, i.e. replace the controller's upstream, not rebuild the SOCKS5 server.

### 5.3 Anti-flapping

| Constant | Value | Rule |
| --- | --- | --- |
| `minDwell` | 60 s | after a switch, no switch back to the previous candidate for this long |
| `maxSwitches` | 3 per 10 min | beyond that, stay on the current candidate and log `smart route: flapping, staying` |
| `switchHysteresis` | 30 % | switch for *speed* only if the new latency is 30 % better, or the old is above `decoySlow` |
| `switchBack` | 2 successes | a candidate that failed is tried again only after another candidate served 2 successful probes |

### 5.4 State machine

```
            ┌──────────┐   enabled     ┌───────────┐
            │ Disabled ├──────────────►│  Probing  │
            └──────────┘   disabled    └─────┬─────┘
                 ▲                          │ all fail
                 │                          ▼
                 │                    ┌───────────┐
                 │  candidate change  │  Failed   │◄── network lost
                 │                    └─────┬─────┘
                 │                          │ retry after 30s (x2 to 5min)
                 │                          ▼
            ┌────┴─────┐   probe ok    ┌───────────┐
            │ Connected│◄─────────────┤ Switching │
            └────┬─────┘               └─────┬─────┘
                 │ dead tunnel / 2 fails     ▲
                 └───────────────────────────┘
```

| From | Event | To | Action |
| --- | --- | --- | --- |
| Disabled | setting on | Probing | start a ladder |
| Probing | first success | Connected | save winner, log `Route: <id> (<why>)` |
| Probing | all fail / 10 s | Failed | backoff 30 s, ×2, max 5 min |
| Connected | dead tunnel | Switching | mark fail, choose next, rebuild upstream |
| Connected | network change | Probing | new key, new ladder (§4.3 winner if any) |
| Switching | new upstream ready | Connected | note the switch time |
| Switching | next also fails | Switching | next candidate, until the list ends |
| any | setting off | Disabled | stop the supervisor, leave the current path |

### 5.5 Acceptance criteria (item 5)

1. Killing the upstream session (fake transport that closes) moves to the next candidate within 30 s with the fake clock, and client connections are retried, not refused.
2. Forcing 4 switches in 10 min stops at 3 with the flapping log line.
3. A switch for speed happens only when the latency is 30 % better.

---

## 6. Item 6 — UDP-aware routing

### 6.1 What "UDP-capable" means per candidate

| Candidate | UDP to any port? | UDP to Mozilla's list? | Code |
| --- | --- | --- | --- |
| `mozilla-h2*`, `mozilla-h1*` | no | yes (80, 443, 3478, 8080, 8443, 49152-65534) | `proxy.UDPPorts()` (`udp.go:54`), CONNECT-UDP (`udp_h2.go`) |
| `warp-*`, `warp-through-mozilla` | yes | yes | `warpUDPOpener` (`service/warp.go:788`), `SetWarpUDP` (`proxy/udp.go:69`) |
| `mozilla-h3` | no (QUIC only) | – | – |

### 6.2 The rule

```go
// ChooseFor selects the candidate for one client flow. udp is true for a UDP
// association, call is true when the destination looks like a call (UDP to a
// port outside Mozilla's list).
func (s *SmartRoute) ChooseFor(ctx context.Context, key string, udp, call bool) (Candidate, error)
```

- A call (`udp && call`) needs a candidate with `UDP == true`. If the TCP winner is not UDP-capable, use `WinnerUDP`; if that is empty, the first UDP-capable candidate in the operator's ladder, in order: `warp-through-mozilla`, `warp-masque-h2*`, `warp-gool`.
- The choice is remembered separately (`Memory.WinnerUDP`) so calls do not re-probe.
- If no candidate carries the call: refuse at once with `refused_no_udp_path` (a clear failure code) instead of a timeout. The TUN already refuses UDP to ports it cannot carry (`core/internal/service/routing.go:189`); this makes the reason explicit.
- Do not switch the TCP candidate because of a call: calls and TCP have separate winners on the same network.
- `tun.quic` stays off by default; do not change it.

### 6.3 Acceptance criteria (item 6)

1. On a network whose winner is `mozilla-h2`, a UDP flow to `149.154.167.51:599` (Telegram) uses `warp-through-mozilla` or `warp-masque-*`, never `dns`/`refuse` silently.
2. With no UDP path, the flow fails with `refused_no_udp_path` in under 1 s.
3. The TCP flow keeps its candidate while the call path is chosen.

---

## 7. Item 7 — Optional signed remote priors

### 7.1 Goal

A small JSON file on GitHub can carry the ladder/gateway knowledge of other users, so a fresh install starts closer to a working path. It must be **optional** and the app must behave exactly as today when it is missing, stale, or wrong.

### 7.2 Format

`https://raw.githubusercontent.com/alirezaiwisi1/AROPL-VPN/main/docs/smart-route/priors.json` (one file, read-only, cached):

```json
{
  "version": 1,
  "issued": "2026-12-19T00:00:00Z",
  "expires": "2027-03-19T00:00:00Z",
  "ladders": [
    {"key": "cell:43235", "order": ["mozilla-h2-decoy", "mozilla-h2", "warp-masque-h2-frag"], "why": "Irancell: spoof first"}
  ],
  "fake_snis": ["chatgpt.com", "www.chess.com"],
  "signature": "base64(ed25519 over the canonical JSON without this field)"
}
```

- Signed with the release key already used for updates (`core/internal/signing`, the `-X ...signing.Key` route). Reuse it; do not add a key.
- Canonical form: the JSON object with keys sorted, `signature` removed, UTF-8, as `encoding/json` marshals a `map[string]any` with sorted keys. Verification failure = ignore the file, log one line.
- Bounds: at most 40 ladders, at most 6 candidates per ladder, at most 3 names, names validated with `evasion.ValidSNI`. Reject the file on any bound.
- Only the *order* and the *names* can be set. Priors never carry an address, a token, or a user identifier.

### 7.3 Fetch and cache

| Item | Value |
| --- | --- |
| When | once per start, and 24 h after the last success; never while the proxy is asleep |
| Through | the current tunnel if one exists, else direct (the same `fetchDirect` as the operator lookup) |
| Cache | `data/priors.json`, 0600, with the fetch time |
| Offline | no fetch, use the cache; a cache older than its `expires` is ignored |
| Setting | `network.smart_route_priors` (bool, default **true**); off = no fetch at all |
| Size limit | 64 KiB |

### 7.4 Merge order

1. Device memory winner (§4) — highest.
2. Remote prior for the key.
3. The built-in table (§2.2).

A prior never overrides a device winner. A prior that names an unknown candidate ID is dropped with a log line.

### 7.5 Acceptance criteria (item 7)

1. With the network off, the app starts and connects exactly as today (no error line, no wait).
2. A file with a bad signature is ignored, and the built-in table is used.
3. A file with an unknown candidate or 41 ladders is rejected whole.
4. Nothing in the prior file can name an IP, a token or an account.

---

## 8. Item 8 — UI placement

### 8.1 The current layout, and why the new controls go where they do

The settings list is ordered by groups in `app/lib/ui/settings_page.dart:95-124`, and the sections are `SettingsSection` (`:78`). "Connection" already holds the transport choice, `ip_version` and `tun.mtu` ( `:743` panel `sectionConnection` ). Smart Route *chooses the transport*, so it belongs in that same panel, above the transport choice, because when it is on the transport choice is advisory. "SNI Spoofing" is a TLS technique, next to `hello_split` and the WARP SNI field, which today live in the "TLS fragment" panel ( `:1144` ). The user asked for it under **Advanced/Connection**: put it at the end of the Connection panel, below `tun.mtu`, so it is visible without opening another page, and the TLS-fragment panel gets a one-line pointer to it ("SNI spoofing: Connection").

Manual modes stay as they are: Smart Route off = today's behaviour, and `h1/h2/h3` stays a manual choice.

### 8.2 Widgets

**File:** `app/lib/ui/settings_page.dart`, in `_connection` (`:743`), first child of the `Panel`:

```dart
// Smart Route: the switch, and a read-only line that says what it chose and
// why (GET /api/status -> smart_route).
Switch row:
  title: l.smartRoute            ("Smart Route")
  subtitle: l.smartRouteHint     ("Find a working way automatically, and change it when the network changes")
  value: _bool(['network','smart_route'], fallback: true)
```

Below it, when on:

```text
Route: WARP MASQUE + SNI spoof (WARP's gateways blocked here)
```

This is a `Text` fed by `GET /api/status` field `smart_route` (a new object, §8.4). It is **read-only**. It shows `Finding…` while Probing and `Retrying in 30 s` while Failed. Tapping it opens the Logs page ( `app/lib/ui/logs_page.dart` ) — no new page.

At the end of the panel (after `tun.mtu`):

```dart
// SNI Spoofing: Auto (Smart Route decides), On, Off, and the fake names.
RadioGroup<String>:
  ('auto', l.sniSpoofAuto, l.sniSpoofAutoHint),
  ('on',   l.sniSpoofOn,   l.sniSpoofOnHint),
  ('off',  l.sniSpoofOff,  l.sniSpoofOffHint),
// Editable field, comma-separated, shown for auto and on:
_TextSetting(label: l.sniSpoofNames, hint: l.sniSpoofNamesHint,
             value: _str(['network','sni_spoof_names']) or the default list)
```

- The field is written to `network.sni_spoof_names` (a JSON array). The UI joins with `", "`.
- Validation uses the same rule as `ValidSNI`; show `l.sniSpoofNamesInvalid` on error.
- On Android the panel is a page of its own (`SettingsSection.section`); the layout is the same widget.

### 8.3 Localisation

- Add keys to the app's English source: `smartRoute`, `smartRouteHint`, `routeLine`, `routeFinding`, `routeRetry`, `sniSpoof`, `sniSpoofAuto`, `sniSpoofAutoHint`, `sniSpoofOn`, `sniSpoofOnHint`, `sniSpoofOff`, `sniSpoofOffHint`, `sniSpoofNames`, `sniSpoofNamesHint`, `sniSpoofNamesInvalid`.
- Persian (`app_localizations_fa.dart`) must be filled: the primary users are in Iran.
- Other languages: English fallback is acceptable for one release.

### 8.4 Status contract

**File:** `core/internal/service/dashboard_api.go`, in the `GET /api/status` struct (`:26-40`):

```go
// SmartRouteStatus is the supervisor's state for the app.
type SmartRouteStatus struct {
    Enabled    bool   `json:"enabled"`
    State      string `json:"state"`      // "probing", "connected", "switching", "failed", "off"
    Candidate  string `json:"candidate"`  // "mozilla-h2-decoy"
    Transport  string `json:"transport"`  // "HTTP/2"
    Technique  string `json:"technique"`  // "SNI spoof"
    Why        string `json:"why"`        // the table's reason, or "remembered winner"
    Since      string `json:"since"`      // RFC3339
    RetryIn    int    `json:"retry_in"`   // seconds, 0 when not failed
    FakeSNI    string `json:"fake_sni,omitempty"`
}
```

The Flutter model adds it in `app/lib/core/models.dart` (next to the other status types), and `app/lib/core/core_api.dart` parses it.

### 8.5 Acceptance criteria (item 8)

1. Smart Route is on by default on a fresh install.
2. The Connection page shows the switch, the read-only Route line, and the SNI Spoofing radio group with the fake-name field.
3. `network.smart_route = false` restores today's behaviour, and the transport choice works as before.
4. Turning SNI Spoofing to `off` in Auto mode removes the `-decoy` candidates from the ladder on the next choose.
5. The Persian build shows Persian labels; no English string leaks in the fa locale.

---

## 9. Item 9 — Privacy

| Requirement | How |
| --- | --- |
| No personal data leaves the device | No analytics, no crash upload, no ASN lookup by default. The only new outbound request is the priors file (`raw.githubusercontent.com`), which carries no identifier. |
| What is stored | `smart-route.json`: the network key, candidate IDs, counts, latencies, the fake SNI that worked. No address, no SSID, no MAC, no IMSI, no token. |
| Where | the app's data folder, `0600`, atomic write ( `securefile` ), like `ways.json`. |
| What is logged | candidate IDs, the network key, timings. The fake SNI is logged (it is not secret). Never the real SNI of a user's destination: the decoy layer logs only its own remote address and the plan, as PattNG does. |
| Enabling the decoy | it changes packets on the wire (a fake hello), nothing else. It sends no data about the user. |
| Remote priors | a public, signed, read-only file; no identifier in the request beyond the app's IP, which GitHub sees anyway for an update check; can be turned off. |

---

## 10. Ordered task list (small commits, one idea each)

Branch: `feat/smart-route`. Each line is one commit; the message is the subject.

1. `docs: protocol inventory and smart-route specification` — **this commit** (the two files only).
2. `core/netfinger: network identity and the memory key` — package, tests. No wiring.
3. `android: report network identity to the core` — `CoreService.reportIdentity`, `mobile.SetNetworkIdentity`; no behaviour change.
4. `core/tlsdecoy: port PattNG's decoy ClientHello (MPL-2.0)` — the package, the licence file, headers, unit tests with a loopback socket. **No transport uses it yet.**
5. `core/tlsdecoy: TTL measurement and the hop cache` — `hops.go` port and tests.
6. `core/tlsdecoy: config, validation and the egress/protect controller` — `Config`, `Set`, `Wrap`; `egress.Control` for probe sockets so they stay out of the TUN.
7. `proxy: wrap the upstream dial with the decoy layer` — one call in `handshakeAt`; `network.sni_spoof*` config keys and validation; **behaviour unchanged while the config is empty**.
8. `app: SNI Spoofing setting (Auto/On/Off, fake names)` — settings panel, l10n en+fa, config round-trip.
9. `core/smartroute: candidates, ladder table, scoring` — pure logic and tests; no wiring.
10. `core/smartroute: probes with the fake clock` — the ladder runner and its tests; a fake transport registry.
11. `core/smartroute: memory file` — read/write, bounds, expiry, tests.
12. `service: let Smart Route choose the upstream` — `Daemon.wake` hook, `smart_route` status object, `GET /api/status`; Smart Route is **off by default in this commit**.
13. `service: live failover and anti-flapping` — state machine, dwell, switch budget; tests.
14. `service: UDP-aware choice` — `ChooseFor`, `WinnerUDP`, the refusal code.
15. `service: signed priors (optional)` — verifier, cache, merge, setting.
16. `app: Smart Route switch and the Route line` — the Connection panel, status model.
17. `service: turn Smart Route on by default` — the default flip, and the release note.
18. `docs: operator test results and ladder updates` — the outcomes of the manual tests (§11.3), the ladder table changed to match.

SNI spoofing (commits 4–8) lands **before** Smart Route uses it (commit 12 onward): the protocol layer must be proven on its own before a supervisor depends on it.

---

## 11. Test plan

### 11.1 Unit tests, fake transports, fake clock

| Test | What it proves |
| --- | --- |
| `tlsdecoy/plan_test.go` | `buildDecoyPlan` keeps the length, the SNI is replaced, a hello without SNI returns "unchanged" |
| `tlsdecoy/spoof_before_hello_test.go` | **the order test**: with `Drop: 255` the loopback server receives the decoy hello with the fake SNI first, then the real hello with the real name; the total length is unchanged |
| `tlsdecoy/spoof_drop_test.go` | with `Drop: 1` the far end sees no decoy, and a real `tls.Client` handshake still completes (the retransmission carried the real bytes) |
| `tlsdecoy/strict_test.go` | `strict` closes the connection instead of sending unchanged |
| `tlsdecoy/hops_test.go` | `ttlCache` lowers the margin on a reach, raises it after 2 failures, re-measures after `ttlRetry` (fake clock) |
| `smartroute/ladder_test.go` | the table is well formed: every ID exists, no duplicate, no `h3`, no `warp-wg` |
| `smartroute/probe_test.go` | first success cancels the rest; ≤ 6 probes; ≤ 10 s with the fake clock |
| `smartroute/score_test.go` | a remembered winner first; a stale winner dropped |
| `smartroute/memory_test.go` | 0600, atomic, corrupt file ignored, 40-network bound |
| `smartroute/fsm_test.go` | every transition in §5.4, anti-flap budget |
| `smartroute/udp_test.go` | a call never takes a TCP-only candidate; refusal in < 1 s |
| `service/smartroute_status_test.go` | `GET /api/status` carries `smart_route` with the five required fields |

The fake transport registry is an interface in the package:

```go
// Transport opens one probe and, on success, builds a session for the real
// traffic. The real implementation wraps proxy.NewController; the tests use a
// table of results and latencies.
type Transport interface {
    Probe(ctx context.Context, c Candidate) (time.Duration, error)
    Build(ctx context.Context, c Candidate) (proxySession, error)
}
```

`proxySession` is the existing interface (`OpenTunnel`, `Close`; `core/doc/ARCHITECTURE.md` "Runtime interfaces").

### 11.2 The order test, precisely

The requirement "the spoof layer sends the fake packet before the real ClientHello" is proven twice:

1. **At the wire.** A test TLS server on `127.0.0.1` that records every byte it receives (no TTL trick; `Drop` set to `255` so the decoy is not dropped locally). The recorded stream must start with a ClientHello whose SNI is the fake name, followed by a ClientHello whose SNI is the real one. Parse with the same `sniSpan` helper the layer uses, and cross-check by feeding the second hello to a real `tls.Server`.
2. **On the socket.** A test that sets `Drop: 1` and asserts the server received **no** decoy and the handshake still completed with a real `tls.Client` (the retransmission carried the real bytes). This proves the swap works.

`net.Pipe` cannot be used: the layer needs `syscall.Conn` with a real socket. Use `127.0.0.1:0`.

### 11.3 Manual tests per operator

One phone per operator, the release build, the ladder default for that operator:

| Test | Steps | Pass |
| --- | --- | --- |
| Cold start | fresh install, connect on mobile data | connects without opening Settings; the Route line names a candidate |
| SNI filter | if plain h2 fails, the ladder must reach `mozilla-h2-decoy` | the Route line says "SNI spoof", and blocked pages load |
| Voice call | Telegram call, 60 s | audio both ways; the log shows a UDP-capable candidate |
| Airplane cycle | airplane on 10 s, off | reconnects within 30 s; the memory winner is tried first |
| Wi-Fi → mobile | switch mid-download | the download resumes; the key changes in the log |
| WARP gateways | a network where WARP's gateways are blocked | the ladder reaches `warp-through-mozilla` and calls work |
| Battery | 30 min idle, then 10 min browsing with the decoy on | `dumpsys batterystats` wakeups from the app are within 20 % of the same run with the decoy off |

Operators to cover: Irancell (`43235`), MCI (`43211`), RighTel (`43220`), TCI (`43214`), one ADSL/fiber line (Shatel or Mokhaberat), one Wi-Fi network.

### 11.4 What to record

For each manual test, one line in `docs/smart-route/results-<date>.md`: operator key, candidate that won, time to first byte, the decoy's TTL if any, the call result, and the failures seen. This is the only way the ladder table gets better; §2.2's reasons are hypotheses until then.

---

## 12. Not building

- **No Xray core, no v2ray config support.** The decoy layer is ported, not the client.
- **No root path, no `iptables`, no raw sockets.** The decoy uses the app's own sockets and `protect()`.
- **No WireGuard outside the Irancell row.** `network.warp_protocol: wg` passes `--wg` (no `--h2`), and the `cell:43235` ladder tries `warp-wg` and `warp-wg-mozilla`; other operators keep the MASQUE ways.

WireGuard is no longer excluded: the pinned Aether v2.5.0 `--help` lists `--wg, --wireguard, --warp`, with `--bind`, `--upstream` and `--peer` (checked). The user reports WireGuard connects on Irancell; we have not measured it, on a device or a call.
- **No new permission** (no location, no phone state, no `QUERY_ALL_PACKAGES`).
- **No analytics, no telemetry, no crash upload.**
- **No `h3` in any default ladder.**
- **No new settings page.** Two controls in the existing Connection panel.
- **No auto-update of the priors file while the proxy is asleep**, and no fetch when the setting is off.
- **No change to the account, quota, sign-in or routing-rule machines.**
- **No decoy for QUIC, WireGuard, or the user's upstream proxy chain.**
- **No UI for the decoy's method or TTL.** They are config-only (`sni_spoof_method`, `sni_spoof_ttl`), with defaults that work.

---

## 13. Risks

| Risk | Impact | Mitigation |
| --- | --- | --- |
| The pinned Aether v2.5.0 build differs from the `patterniha` v2.5.0 tag | `--wg`, `--handshake-via`, `--opener stun` may not exist; the gool/fragment ways might differ | verify `aether --help` on a device before the ladder changes; keep WARP candidates behind `warp.Available()` |
| The spoof does not work under uTLS's write shape (buffered hello, split writes) | the decoy never sees a whole ClientHello, so no decoy is sent | the order test (§11.2) with a real uTLS handshake; if it fails, wrap **inside** uTLS by handing it a `net.Conn` whose `Write` is the decoy buffer (same package, one function) |
| A middlebox that reassembles TCP | the real SNI is read second; the technique fails | the ladder falls through to WARP; do not ship a claim that it works |
| TTL measurement fails on some operators (mark/device cannot be copied) | no decoy on that network | `Drop: 0` = "auto": the connection is sent unchanged, not broken |
| Battery: a 3 s verdict watcher per connection | measurable on a browser opening many connections | only start the watcher when the plan used a decoy, and cap it at `decoyVerdictWait`; measure in §11.3 |
| Smart Route probes spend quota | a ladder of 6 × a small GET, per network change | 6 probes max, `probeURL` is tiny, a winner is remembered, a success is reused |
| Smart Route and the existing failover/Renewal machines fight | double switching, log noise | Smart Route replaces only the *choice*; `ServerFailover`, quota and renewal stay as they are; one mutex and a generation counter |
| A bad prior file | wrong ladder for everyone | signature, bounds, device memory wins, a prior is dropped whole on any error |
| GPL/MPL confusion over the port | licence challenge | file headers, `LICENSE-MPL-2.0`, a README note; no Xray code outside `core/internal/tlsdecoy` |
| A probe that needs a real request is slow on a bad network | a ladder that times out on all | per-candidate 2.5 s, the ladder 10 s, a second round for WARP-through-Mozilla only |

---

## 14. What remains unknown, and must be answered by a device test

1. The exact `--help` of the pinned Aether build (`--wg`, `--protocol`, `--handshake-via`, `--opener`).
2. Whether Aether's h2 MASQUE leg carries UDP.
3. Which Fastly ranges, if any, each Iranian operator blocks.
4. Whether the decoy layer composes with uTLS in this codebase (§13, row 2).
5. Whether IPv4 options are permitted to an app on the target Android versions in Iran's OEM builds (Samsung, Xiaomi).
6. The real blocking pattern for each operator: the table in `PROTOCOLS.md` §6 is hypotheses, and §11.4 is the way to replace them with facts.
