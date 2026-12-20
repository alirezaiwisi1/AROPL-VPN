# AROPL-VPN protocol inventory, and PattNG SNI spoofing

Status: analysis, no application code changed.
Repository: `alirezaiwisi1/AROPL-VPN`, commit `425096d` (branch `main` at the time of writing).
PattNG: `patterniha/PattNG` branch `my-releases`, commit `e634496`; Xray fork `patterniha/xray-core` commit `be084ade21cd`.

All line numbers are from the commits above. A line number can move when the code changes.

## 0. How to read the evidence tags

Every statement about behaviour carries one tag:

| Tag | Meaning |
| --- | --- |
| **[code]** | Read in the source, with `file:line`. |
| **[doc]** | A project document, or an upstream README or help text, with a link. |
| **[assumed]** | A reasonable reading, not proven. |
| **[unknown]** | Needs a device test. Say so, do not guess. |

No claim here says "Iran blocks X" without a tag. Measurements from real operators are missing. They must come from the test plan in SPEC.md.

## 1. Build, pinned pieces, and the shape of the client

| Piece | Value | Evidence |
| --- | --- | --- |
| Go module | `go 1.27.5` | [code] `core/go.mod:3` |
| QUIC/HTTP/3 | `quic-go v0.66.0` | [code] `core/go.mod:6` |
| TLS fingerprint | `refraction-networking/utls v1.8.2` | [code] `core/go.mod:7` |
| WARP engine | Aether **v2.5.0**, built from `CluvexStudio/Aether`, downloaded as a pinned archive with a SHA-256 per platform | [code] `.github/actions/warp-engine/action.yml:4`, `:27-39` |
| WARP on Android | shipped as `libaether.so`, started by the core as a child process | [code] `.github/workflows/build.yml:228`, `core/internal/warp/warp.go` package comment |
| TUN stack on Android | hev-socks5-tunnel 2.21.0 (C), bound from Kotlin | [code] commit `ab05e52` message; `app/android/app/src/main/kotlin/com/arman/firefoxvpn/Tun2Socks.kt` |
| Android API | `minSdk = maxOf(24, flutter.minSdkVersion)`, `gomobile bind -androidapi 24` | [code] `app/android/app/build.gradle.kts:52`, `.github/workflows/build.yml:216` |
| Local proxy | SOCKS5 and HTTP on `127.0.0.1:10810` | [code] `core/internal/config/config.go:39` |
| Dashboard | `127.0.0.1:10820` | [code] `core/internal/config/config.go:40` |
| Connection timeout (open a tunnel through Mozilla) | 20 s | [code] `core/internal/config/config.go:51` |
| Client handshake at the local proxy | 10 s | [code] `core/internal/config/config.go:55` |

Shape: a Go core owns all upstream connections. The Flutter UI and the Android `VpnService` are clients of the core. On Android the core runs in the app process; `CoreService` is the `VpnService`, and hev-socks5-tunnel moves every app's packets from the TUN device into the core's SOCKS5 port ( [code] `app/android/app/src/main/kotlin/com/arman/firefoxvpn/CoreService.kt:456` startTunnel, `:465` `Mobile.tunConfig`, `:476` `applyApps` ).

## 2. The Mozilla tunnel

### 2.1 What it is

AROPL VPN is a fork of Arman VPN, which speaks Mozilla's "VPN" proxy protocol: an HTTPS proxy on Fastly that accepts `CONNECT` (TCP) and CONNECT-UDP (UDP) for an authenticated Firefox Account user ( [code] `README.md`, `core/doc/ARCHITECTURE.md` "Traffic paths" ). The client looks like desktop Firefox on purpose, because Fastly refuses non-browser TLS fingerprints with HTTP 406 ( [code] `core/internal/firefoxtls/firefoxtls.go:1-5` ).

### 2.2 Endpoint selection

| Step | Code | Notes |
| --- | --- | --- |
| Remote Settings server list | `serverlist.Fetch` (`core/internal/serverlist/serverlist.go:155`) | Countries → cities → servers; a missing port is 443 ( [code] `serverlist.go:27`, `:125` ) |
| Filter out quarantined servers | `ConnectCandidates` (`core/internal/proxy/selection.go`) | Only `connect` protocol with `https` scheme |
| Persisted choice, else a pick | `ResolveWithStateAndCountry` ( [code] `core/internal/proxy/selection.go:85` ) | Reads `selection.json`; picks the first city of the location and one server at random |
| Avoided servers | `ServerFailover.Avoided` | Skipped while another server of the location exists |
| Edge (address) override | `proxy.SetEdge`, `ParseEdge` ( [code] `core/internal/proxy/edge.go:75` ) | `network.edge`: an IP or a CIDR; recommended location only |
| Spare addresses | `spareEdgesFor` ( [code] `edge.go:40` `.fastly-masque.net` suffix ) | Other anycast addresses of the same name; staggered 1.5 s ( [code] `edge.go:295` ), at most 3 per connection ( [code] `edge.go:299` ) |
| Address memory | `workingSpares`, `ownFailed` (5 min, [code] `edge.go:303` ), `stalledEdges` (10 min, [code] `edge.go:310` ) | The address that answered last is tried first; a stalled one goes last |

Result: the client dials `HOST:PORT` of a Fastly name such as `*.fastly-masque.net` ( [code] `core/internal/service/dnstest.go:63`; tests use the same names, `core/internal/proxy/edge_test.go:79` ). The server's own name stays the TLS name and the certificate check, also for an edge address.

### 2.3 Authentication and token flow

1. Firefox Account sign-in gives an OAuth **access token** ( [code] `core/internal/fxa/fxa.go`, `tokens.go` ).
2. The core calls Guardian with that token: `guardian.FetchProxyPass` ( [code] `core/internal/guardian/guardian.go:202` ). The answer is a **ProxyPass JWT** plus quota headers.
3. Every tunnel request carries the pass as a bearer token: HTTP/2 `Proxy-Authorization: Bearer <pass>` ( [code] `core/internal/proxy/upstream_h2.go:381` ), HTTP/1.1 the same header in the `CONNECT` request ( [code] `core/internal/proxy/upstream_h1.go:150` ), HTTP/3 the same ( [code] `core/internal/proxy/upstream_h3.go:190` ), and CONNECT-UDP the same in lower case ( [code] `core/internal/proxy/udp_h2.go:457` ).
4. The pass is renewed by the controller before it expires; the token is replaced in place when possible ( `proxySessionTokenUpdater`, `core/doc/ARCHITECTURE.md` "Runtime interfaces" ).
5. Fastly may answer the **account API** with a JavaScript challenge; the core solves it ( `core/internal/fxa/challenge.go` ). Data-plane requests do not use it.

The pass is never written to disk ( [code] `core/doc/ARCHITECTURE.md` "Boundaries for changes" ).

### 2.4 HTTP/2 (default transport)

| Field | Value | Evidence |
| --- | --- | --- |
| Outer protocol | TLS 1.2/1.3 over TCP, ALPN `h2` | [code] `core/internal/proxy/upstream_tls.go:48`, `upstream_h2.go:139` |
| Port | server list port, default 443 | [code] `serverlist.go:27` |
| ClientHello | **desktop Firefox 158**, uTLS custom spec; ALPN `h2, http/1.1` | [code] `core/internal/firefoxtls/firefoxtls.go:20-100` |
| Fallback hello | Go's own `crypto/tls` hello, once per process, after Firefox's hello fails | [code] `core/internal/proxy/upstream_tls.go:30`, `:227` |
| Hello time split | Firefox's hello gets 1/2 of the time left | [code] `core/internal/proxy/upstream_tls.go:44` |
| One connection per session | many CONNECT streams; `StrictMaxConcurrentStreams` | [code] `upstream_h2.go:222` |
| Keepalive | PING every 5 s when idle data; 25 s when no stream; 2 misses = dead | [code] `upstream_h2.go:24-40` |
| Request | `CONNECT authority`, `Host`, `User-Agent` = Firefox's | [code] `upstream_h2.go:376-384` |

What DPI sees: one long-lived TLS connection to a Fastly anycast name. The SNI is the real Fastly name. The ClientHello is Firefox's. The CONNECT targets are inside TLS.

### 2.5 HTTP/1.1

| Field | Value | Evidence |
| --- | --- | --- |
| Outer protocol | TLS over TCP, ALPN `http/1.1` | [code] `core/internal/proxy/upstream_h1.go` |
| One TLS connection per tunnel | plus one spare, used if younger than 20 s | [code] `upstream_h1.go` (`h1SpareAge`) |
| Request | `CONNECT authority` with the bearer header, read with `http.ReadResponse` | [code] `upstream_h1.go:150` |
| Reached from HTTP/2 | only when HTTP/2 itself fails (`errProxyHTTP2Unavailable`, HTTP/2 connection error, GOAWAY) | [code] `core/internal/proxy/transport.go` (`advanceLocked`, `http2Failure`) |

DPI sees a short TLS connection per site, each with a real Fastly SNI.

### 2.6 HTTP/3

| Field | Value | Evidence |
| --- | --- | --- |
| Outer protocol | QUIC v1 (UDP 443), ALPN `h3` | [code] `core/internal/proxy/upstream_h3.go:50`, `:165` |
| Tried | only when the user chooses `proxy.transport = "h3"`; never as a fallback | [code] `core/internal/proxy/transport.go` comment `:5-22`, `TransportOrder` `:41` |
| Not with WARP or an upstream proxy | HTTP/3 is dropped to h2 in that case | [code] `core/internal/service/engine.go:617-625` |

### 2.7 UDP through Mozilla

Mozilla's proxy carries UDP with CONNECT-UDP (RFC 9298) over an HTTP/2 connection, one DATAGRAM capsule per packet ( [code] `core/internal/proxy/udp_h2.go:25-30`, `:452-457` ). Only these destination ports are accepted: 80, 443, 3478, 8080, 8443, 49152-65534 ( [code] `core/internal/proxy/udp.go:54` , measured 2026-10-30 per its comment ). QUIC (UDP 443) is refused unless `tun.quic` is on ( [code] `core/internal/service/routing.go:221` ).

So: **TCP always carries; UDP carries only on the listed ports**. Telegram and WhatsApp calls use UDP ports in 1024-65535 in practice, and 3478/500/4500 style ports for STUN relays; that is [assumed] from the protocol, not measured here.

## 3. Cloudflare WARP through Aether

### 3.1 Where it lives

The core does not implement WARP. It runs **Aether** as a child process that offers a SOCKS5 proxy on loopback, and sends its upstream connections to Mozilla through that proxy ( [code] `core/internal/warp/warp.go:1-10` ). On Android, `libaether.so` is the same binary, unpacked from the native library folder ( [code] `core/internal/warp/warp.go` `SetBinary`; `CoreService.kt` `mobile.Mobile.setWarpEngine` ).

### 3.2 The arguments AROPL uses

`engineArgs` ( [code] `core/internal/warp/warp.go:87` ):

```
[--gool | --masque] --h2 --bind 127.0.0.1:PORT  + the way's own arguments
```

plus two environment variables, `AETHER_QUICK_RECONNECT=1` and `AETHER_SCAN=turbo` ( [code] `core/internal/warp/warp.go:511-516` ). The way's own arguments come from `evasion.Tunnels` ( [code] `core/internal/evasion/evasion.go:136` ): `--fragment`, `--masque-sni NAME`, `-6`, and a `custom` way built from `network.warp_sni`.

AROPL therefore uses **MASQUE over HTTP/2 (TCP 443)**, with optional ClientHello fragmentation and an optional alternate SNI, or **gool** (WARP-in-WARP) with `--h2`.

### 3.3 What Aether v2.5.0 offers that AROPL does not use

Read from the v2.5.0 tag of the Aether source, `aether/src/cli.rs`:

| Flag | Aether v2.5.0 | AROPL uses it |
| --- | --- | --- |
| `--wg`, `--wireguard`, `--warp` | yes ( [doc] `patterniha/Aether` tag `v2.5.0`, `aether/src/cli.rs:89`, `--protocol wg` at `:115` ) | **no** |
| `--protocol masque\|wg\|gool\|mim` | yes ( `:115` ) | **no** (only the mode flags) |
| `--handshake-via <CC\|url>` | yes ( `:163` ) | **no** |
| `--opener stun` (STUN before the HTTP/3 handshake) | yes ( `:173`; `aether/src/opener.rs:96-99` ) | **no** |
| `--gool`, `--mim` | yes ( `:91`, `:109` ) | `--gool` only |
| `--fragment`, `--fragment-size`, `--fragment-delay` | yes ( `:194-200` ) | `--fragment` only |
| `--masque-sni` | yes ( `:209` ) | yes |

Caveat: AROPL pins a build of **v2.5.0 by `CluvexStudio`**, not the `patterniha` tag ( [code] `.github/actions/warp-engine/action.yml:4` ). The two are the same version number, but the argument list of the pinned binary is not verified here. **[unknown]** Check the flags of the exact pinned binary on a device (`aether --help`) before Smart Route depends on `--wg`, `--protocol`, `--handshake-via` or `--opener`.

### 3.4 The way ladder, and what "gool" is

`evasion.Tunnels` returns, in order ( [code] `core/internal/evasion/evasion.go:136-160` ):

1. `custom` — `--masque-sni <network.warp_sni>` (only when the user set a name; [code] `evasion.go:174` )
2. `plain`
3. `fragment` — `--fragment`
4. `sni` — `--fragment --masque-sni consumer-masque.cloudflareclient.com`
5. `chatgpt` — `--masque-sni chatgpt.com`
6. `chatgpt-fragment` — `--fragment --masque-sni chatgpt.com`
7. `ipv6` — `-6`

The comments in that file give the reason: Iran resets `www.cloudflare.com` over IPv4 but not `chatgpt.com`, and resets nothing over IPv6. **[code]** That is a project claim, not a measurement in this document.

The engine tries the remembered way for the network first, then the next ways, then repeats ( [code] `core/internal/warp/warp.go` `supervise` ). A scan with no gateway prints `no usable MASQUE gateway found` and the way ladder moves on.

**Gool** = WARP's exit reached through a *second* WireGuard hop inside the MASQUE tunnel: `--gool`, so Cloudflare gives an exit outside the user's country ( [code] `core/internal/warp/warp.go:78-92`; [code] `core/internal/config/config.go:367` `warp_gool` ). In Aether it is "warp-in-warp" ( [doc] `aether/src/cli.rs:91-101` ). AROPL note: gool with `-6` is untried, so the IPv6 way is removed for gool ( [code] `core/internal/warp/warp.go` `Ways` ).

### 3.5 WARP through Mozilla

A second engine (`warp.Via`) can run **inside** Mozilla's tunnel: Aether dials its gateways through a loopback SOCKS5 proxy that the core serves, and every connection on it becomes a Mozilla CONNECT ( [code] `core/internal/service/warp_beside.go:382` `startBeside` ). Mozilla's proxy refuses several gateway ports; the core refuses them before the round trip (`proxy.PortAllowed`).

This is the only path that gives UDP to *any* port on a network where WARP's gateways are blocked: WARP's SOCKS5 carries UDP, Mozilla's TCP tunnel carries the WARP TCP, and calls use WARP's UDP ( [code] `core/internal/service/routing.go:189-215` ). Note the limit: WARP's own tunnel over Mozilla is TCP only — Mozilla's SOCKS `AllowUDP` is `false` for this path ( [code] `core/internal/service/warp_beside.go:309` ). So "WARP through Mozilla" carries the **client's** UDP into WARP's UDP, but the WARP-to-gateway leg itself is… **[unknown]** whether Aether's h2 MASQUE carries UDP capsules or only TCP inside that hop. Needs a device test.

## 4. The local stack

| Layer | What happens | Evidence |
| --- | --- | --- |
| TUN device | Android `VpnService.Builder`: `172.19.0.1/30`, `fdfe:dcba:9876::1/126`, default routes, DNS `172.19.0.2`, MTU 1280 (or `tun.mtu`) | [code] `CoreService.kt:456-480`, `:912` |
| Packet → SOCKS5 | hev-socks5-tunnel (C) opens TCP connections and UDP associations to the core, one thread of its own | [code] `Tun2Socks.kt` object comment; `core/mobile/mobile.go:388` `TunConfig` writes `tun2socks.yml` |
| MTU note | the sample config sets `mtu: 8500`; the phone uses 1280 because WARP carries 1280 and bigger UDP is lost | [code] `app/android/hev-socks5-tunnel/conf/main.yml`; `CoreService.kt:912` |
| Local proxy | SOCKS5 with UDP ASSOCIATE, plus HTTP proxy on the same port | [code] `core/internal/proxy/socks.go`, `http_proxy.go` |
| Upstream chaining | user's own SOCKS5 or HTTP proxy: every connection to Mozilla and the control plane goes through it, names resolved there; HTTP/3 is off then | [code] `core/internal/config/config.go:381-385`, `core/internal/resolver/resolver.go` (`upstreamProxy`), `engine.go:617-625` |
| DNS for the core itself | DoH / DoT / plain, several servers at once | [code] `core/internal/resolver/*`, `config.go` `DNS` |
| DNS for clients | a client's DNS to port 53 that Mozilla refuses is answered by the core over DoH through Mozilla | [code] `core/internal/proxy/route.go` `serveDNS` branch |
| Per-app | Android allow/deny list; the app itself always excluded from its own VPN | [code] `CoreService.kt:536` `applyApps` |
| Per-domain | routing rules: `direct`, `block`, `warp`; geosite/geoip lists | [code] `core/internal/routing/*`, `config.go:180-212` `DefaultWarpRules` |
| IPv4/IPv6 | `proxy.ip_version` = auto, dual, ipv6_first, ipv4, ipv6; affects Mozilla dials only | [code] `config.go` `IPVersion`, `core/internal/proxy/ipversion.go` |
| QUIC from apps | UDP 443 refused unless `tun.quic`, so apps fall back to TCP | [code] `core/internal/service/routing.go:221-232` |

## 5. The fallback logic today

Order and timers, as the code has them:

1. **Transport order.** The user's `proxy.transport` first, then h2 and h1; h3 never as a fallback ( [code] `core/internal/proxy/transport.go:41` `TransportOrder` ). h2→h1 only on an HTTP/2-specific failure. Two failures in a row of a *connected* transport move on ( [code] `transport.go:37` `transportStrikes = 2` ).
2. **Server failover.** 3 failures in a row, or 4 drops within 5 minutes, avoid the server for 15 minutes ( [code] `core/internal/proxy/failover.go:26,34,43,44` ).
3. **Spare edges.** When the server's own address does not answer, other addresses start 1.5 s apart, first success wins ( [code] `core/internal/proxy/edge.go:295` ).
4. **WARP.** A direct connection gets a **5 s head start** ( [code] `core/internal/service/warp.go:62` `warpHeadStart` ); the engine starts beside it. If the direct connection fails, the connection is retried through WARP, which then carries everything until the network changes ( [code] `core/internal/service/warp.go:199` `connectWithWarp` ). WARP is waited for up to **150 s** ( [code] `:70` `warpReadyWait` ).
5. **WARP split.** First, Mozilla's *data* goes directly and only the control plane goes through WARP ( [code] `core/internal/service/warp.go:310` `connectSplit`, `proxy.SetDirectData`). If that fails, all of it goes through WARP. A direct data dial gets 5 s; after a failure it is tried again after 3 minutes ( [code] `core/internal/proxy/upstream_tls.go` `directDataWait`, `directDataRetry` ).
6. **WARP memory.** "WARP was needed" is remembered for **30 minutes** on the same network ( [code] `warp.go:346` `warpNeededFor` ); a network that needed WARP connects through it from the start.
7. **warp_always.** Mozilla only through WARP, or Mozilla directly with WARP inside it, or a race of the two ( [code] `core/internal/service/warp_beside.go:79` `raceWarp`, `:128` `settleRace`; proof of UDP+TCP within 6 s, [code] `:221` `warpProofWait`, `:231` `carriesBoth` ). Mozilla through WARP gets 45 s before WARP alone takes over ( [code] `warp.go:90` ).
8. **WARP alone.** `warp_only`: every tunnel opens on WARP's SOCKS5, no Mozilla, and UDP to any port except 443 ( [code] `core/internal/service/warp.go` `connectWarpOnly`, `routing.go:189` ).
9. **Idle.** After the proxy is off, WARP's tunnel is kept 5 minutes ( [code] `warp.go:101` ), and the proxy can sleep after `proxy.idle_sleep` (config).

What the UI shows: one transport setting (h2/h1/h3), an IPv4/IPv6 choice, an MTU field ( [code] `app/lib/ui/settings_page.dart:743` `_connection`), a WARP panel with Auto/Always/Only/Off and a path choice ( [code] `:1022` `_warp`), and a TLS-fragment panel with a custom-SNI field ( [code] `:1144` `_fragment`). The status line reports the transport in use ( [code] `core/internal/service/dashboard_api.go:32` `Transport` ) and failure codes ( [code] `core/internal/proxy/failure.go:26-65` ). There is **no** line that says *why* a path was chosen.

## 6. Every transport at a glance

| # | Transport | Outer | Port | TLS / SNI / fingerprint | DPI sees | UDP? | Iranian blocking evidence |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Mozilla H2 | TLS/TCP | 443 | real Fastly SNI; Firefox 158 uTLS | long TLS to Fastly anycast; CONNECT inside | yes, CONNECT-UDP on listed ports | SNI filter and IP-range blocks are documented for Iranian DPI generally ( [doc] XTLS discussion #5969 ); this project's own comments record resets of `www.cloudflare.com` ( [code] `evasion.go:136-160` ). **[unknown]** which Fastly ranges are blocked per operator |
| 2 | Mozilla H1 | TLS/TCP | 443 | same | short TLS per site | yes (own H2 connection) | same as 1 **[unknown]** |
| 3 | Mozilla H3 | QUIC/UDP | 443 | same hello profile | QUIC | yes, its own | QUIC is throttled or dropped in Iran ( [doc] project comment, `core/internal/proxy/transport.go:5-22`; [doc] XTLS #5969 ). **[assumed]** |
| 4 | WARP MASQUE H2 | TLS/TCP | 443 | `--masque-sni` (default from Aether, AROPL overrides only when set); Aether's own hello | TLS to a Cloudflare anycast address | yes inside MASQUE **[unknown]** for the h2 leg | WARP's gateway addresses are blocked on some operators ( [code] `core/internal/service/warp_beside.go:1-10` comment: "where WARP's gateways are blocked but Mozilla gets through (Hamrah-e Aval)" ) |
| 5 | WARP gool | TLS/TCP outer, WireGuard inner | 443 outer, 2408 inner | as 4 | as 4 + WG inside | yes | **[unknown]** |
| 6 | WARP WireGuard (`--wg`) | UDP 2408 + fallbacks | 2408 etc. | none (WG handshake) | WireGuard handshake | yes | Common reports say WireGuard is blocked or throttled on Iranian mobile operators; the user reports it connects on Irancell. **Not measured by us.** Wired as `warp-wg` and `warp-wg-mozilla` in the Irancell ladder |
| 7 | WARP through Mozilla | TLS/TCP (Mozilla) + WARP inside | 443 | real Fastly SNI | one TLS to Fastly | client UDP yes; gateway leg **[unknown]** | as 4 |
| 8 | User's upstream proxy | whatever the user runs | as set | as set | depends | no (TCP only for HTTP CONNECT) | out of scope |
| 9 | TCP fragmentation (`hello_split`) | TLS/TCP | 443 | real SNI, split across segments or records | a ClientHello in pieces | no | documented technique ( [doc] XTLS #5969 item 3 ); no split at record layer over the network **[assumed]** |

Notes that matter for the spec:

- Unknown UDP flows are dropped after roughly a dozen packets on Iranian mobile networks: **[assumed]**, widely reported, not measured here. It is the reason `tun.quic` is off and QUIC falls back to TCP.
- WireGuard on Irancell: the user reports it connects ( **not measured by us** ). AROPL now passes `--wg` ( `network.warp_protocol: wg`, no `--h2` ), and the Irancell ladder tries `warp-wg` and `warp-wg-mozilla` after the plain and spoof paths.
- SNI filtering is the technique PattNG's spoof defeats ( §7 ). The project already has a weaker cousin: `hello_split` (split, not spoof).

## 7. Code that exists but is unused, or half-wired

| Item | State | Evidence |
| --- | --- | --- |
| Aether `--wg` / `--protocol wg` | passed for `network.warp_protocol: wg` ( `warp-wg`, `warp-wg-mozilla` ) | [code] `core/internal/warp/warp.go` `engineArgs`, `Protocol`; [doc] `aether/src/cli.rs:89,115` |
| Aether `--handshake-via` | available, **never passed** | [doc] `aether/src/cli.rs:163` |
| Aether `--opener stun` | available, **never passed**; no STUN-first opener in AROPL | [doc] `aether/src/opener.rs:96-99` |
| Aether `--mim` | available, **never passed** | [doc] `aether/src/cli.rs:109` |
| `--fragment-size`, `--fragment-delay` | available, **never passed** (defaults only) | [doc] `aether/src/cli.rs:199-200` |
| `network.edge` | config only, no app setting | [code] `core/internal/proxy/edge.go:28-34`; `core/doc/CONFIGURATION.md:18` "config only, no setting in the app" |
| `evasion.Profile` (`Authorize`, `Spares`, `Prepare`) | interface for a build-time profile; the built-in one returns nothing | [code] `core/internal/evasion/evasion.go:20-60` |
| `network.allow_locked` | ignored, kept only to load old files | [code] `config.go` `Proxy.AllowLocked` |
| `warp_gool` + IPv6 way | gool removes the IPv6 way, with a `shortcut` comment | [code] `core/internal/warp/warp.go` `Ways` |
| UI WARP SNI field | shares the TLS-fragment radio group with "Custom"; a custom name also changes the fragment panel | [code] `app/lib/ui/settings_page.dart:1144-1200` |
| `proxy.transport = h3` | forced back to h2 whenever WARP or an upstream proxy carries the traffic | [code] `core/internal/service/engine.go:617-625` |

## 8. PattNG SNI spoofing ("zero-copy")

### 8.1 Exactly where it lives

Not in the Android app, not in `AndroidLibXrayLite`, and not in Aether. It is a **patch to Xray-core**, in `patterniha`'s fork:

| Piece | Location |
| --- | --- |
| Option parser | [code] `patterniha/xray-core` `transport/internet/dialmode.go:100` `CheckDialMode`, `:114` `parseDialMode` |
| Decoy spec parser | [code] `transport/internet/decoy/decoy.go:74` `Parse` |
| Connection wrapper | [code] `transport/internet/decoy/decoy.go:107` `NewConn`; Linux/Android body `transport/internet/decoy/conn_linux.go:66` `newDecoyConn` |
| Plan (what to send, what to keep) | [code] `decoy/decoy.go:465` `buildDecoyPlan` |
| The write that swaps decoy for real bytes | [code] `decoy/conn_linux.go:173` `spoof`, `:660` `decoySend` |
| Zero-copy buffers | [code] `decoy/conn_linux.go:702` `newDecoyBuffer` |
| Hop (TTL) measurement | [code] `decoy/conn_linux.go:410` `measureHop` |
| TTL cache and learning | [code] `decoy/hops.go:121` `decoyTTL`, `:196` `reached` |
| Result watching | [code] `decoy/conn_linux.go:313` `watchDecoy` |
| Wiring into the dialer | [code] `transport/internet/system_dialer.go:84` `decoy.NewConn(conn, dialOpts.fakeSni, controllers)`; config side `infra/conf/transport_sockopt.go:217` `CheckDialMode` |
| Non-Linux stub | [code] `decoy/conn_other.go:10` returns an error, so the feature is Linux/Android only |

PattNG exposes it as the **`dialMode`** field of an outbound's `streamSettings.sockopt`:

- field: [code] `V2rayNG/app/src/main/java/com/v2ray/ang/dto/entities/ProfileItem.kt:93` `dialMode`
- written to the config: [code] `.../ui/mobile/server/ServerUiState.kt:407`
- share link: [code] `.../fmt/FmtBase.kt:75` (read `dialMode`), `:132` (write it)
- presets in the editor: [code] `.../res/values/arrays.xml:391-402` — `oob.0`, `oob.0,0`, `ttl.10`, `Decoy222.auto.chatgpt.com`
- the decoy presets come from the commit `bd9a7e6` "Offer oob.0,0, ttl.10 and Decoy222.auto.chatgpt.com as dialMode presets" (PattNG).

Which commit introduced it: the release that first carries it is **PattNG v2.4.6-P82**, whose body says *"Add SNI-Spoofing (zero copy) by @parsa222"* ( [doc] `https://github.com/patterniha/PattNG/releases` ). The commit is `5d008fa` in the PattNG history. Its source is in `patterniha/xray-core`, pinned by `AndroidLibXrayLite/go.mod` (`replace github.com/xtls/xray-core => github.com/patterniha/xray-core v0.0.0-20261214080148-be084ade21cd`), i.e. the Xray fork commit **`be084ade21cd`** ("Patterniha/Xray-core v26.12.15").

Note: the standalone `patterniha/SNI-Spoofing` repo (a Python proxy with WinDivert) is a different implementation of the same idea. PattNG does **not** use it.

### 8.2 How it works, step by step

1. **The dial is watched.** `newDecoyConn` wraps the dialed TCP connection. It refuses `tcpFastOpen` and MPTCP, because both change the write path ( [code] `conn_linux.go:66-80` ).
2. **The first write is the ClientHello.** `Write` sees it and builds a plan: the real ClientHello split into `pre` (nothing), `real` (the hello up to the end of its SNI name), `decoy` (the same length), `tail` (the rest) ( [code] `decoy/decoy.go:465` ).
3. **The decoy carries the fake SNI.** `Decoy222.auto.chatgpt.com` means: make a second, smaller ClientHello for `chatgpt.com`, with fresh random, session ID and key share on every connection ( [code] `decoy.go:465`, `freshHello`), then frame the real write so that the first *N* bytes are exactly the decoy's length ( `tlsRecordSplit` ).
4. **The decoy is sent, then overwritten in the kernel's own memory.** `decoySend` puts the decoy into a `memfd` page and `sendfile()`s it on the same socket, waits until TCP has queued it and the driver has freed its copies, then `copy(buf.mem, real)` — the queued skb still points at that page, so the *kernel's retransmission carries the real ClientHello*. No second copy of the payload from user space ( [code] `conn_linux.go:660-760` ). This is what "zero-copy" means here.
5. **The decoy is kept from reaching the server.** Two ways ( [code] `hops.go` `decoyDrop` ):
   - **TTL**: the decoy goes out with a low IP TTL (`IP_TTL`/`IPV6_UNICAST_HOPS`), so it dies at a hop before the server but after the middlebox. `auto` measures the server hop with ~12 SYN probes at increasing TTLs, copies the socket's mark/device/local IP, and uses `hop - margin` (margin starts at 2). The TTL is restored right after the send ( [code] `conn_linux.go:410`, `withDrop` ).
   - **IPv4 options** (fallback): four NOP bytes make the packet invalid at the far end (`ipopt`).
   - Or a fixed TTL (`ttl.10`), or a TCP MD5 signature (`md5`).
6. **Proof, and learning.** After the write, `watchDecoy` reads `TCP_INFO`: if the decoy was acked, a retransmit happened. If the server's answer echoes the decoy's session ID, the decoy reached the server and the TTL is lowered (or IP options are dropped) for the next connections ( [code] `conn_linux.go:313`, `hops.go:196` ). A connection that stays silent 3 s after the decoy is a failure and raises the margin back ( [code] `hops.go` `failed`; `conn_linux.go` `verdict` ).
7. **The real bytes always win.** The handshake continues normally without any replay. The server sees a normal ClientHello with the real SNI. No proxy, no MITM, no certificate change.

`oob` and `ttl` are the *other* old techniques in the same `dialMode`: an urgent (out-of-band) byte appended to a leading write (`oob.0,0`), and a per-write TTL (`ttl.10`). They were the older, cheaper variants. `Decoy222` is the one called "SNI spoofing".

### 8.3 Settings, defaults, and where it applies

| Thing | Value |
| --- | --- |
| Config key | `streamSettings.sockopt.dialMode` (string, `;`-separated) ( [code] `SystemDialer`'s `dialOpts.fakeSni`; `infra/conf/transport_sockopt.go:217` ) |
| Share link | `?dialMode=` in the Xray URI ( [code] `FmtBase.kt:75,132` ) |
| Default | empty (off). The presets list exists, but no default spoof is applied ( [code] `arrays.xml:391-402`, `ProfileItem.kt:93` default `null` ) |
| Grammar | `Decoy222.[strict.][clienthello\|fullhello\|hellostart\|hostname\|hex.][auto\|auto-ipopt\|1..255\|ipopt\|md5].<name-or-hex>` ( [code] `decoy.go:74-100`, `dialmode.go:1-70` ) |
| `strict` | a connection that cannot send the decoy as asked is **closed**, not sent unchanged ( [code] `conn_linux.go` `unchanged` ) |
| Name rules | lower-cased; a host name of labels ≤63, total ≤253; an IP is refused ( [code] `decoy.go` `ValidName` ) |
| Applies to | **any Xray outbound's TCP connection** that starts with a TLS ClientHello and uses the freedom dialer: VLESS/Trojan/REALITY/TLS to a server, and the Aether exit node ( [code] `system_dialer.go:84` ) |
| Does not apply to | QUIC/HTTP3 outbounds, KCP, and anything whose first write is not a whole ClientHello. It also cannot be combined with `finalmask` fragment or `tcpFastOpen`/MPTCP ( [code] `conn_linux.go:66-80`; `dialmode.go:70` comment "not under a finalmask that splits the ClientHello" ) |
| Second hello | a HelloRetryRequest's second ClientHello is handled ( [code] `conn_linux.go:173-190` ) |

### 8.4 No root, inside an Android VpnService

- It sets `IP_TTL`, `IP_OPTIONS` or `TCP_MD5SIG` **on its own socket** with `setsockopt`, and sends with `sendfile`/`splice` on that same socket. None of these needs `CAP_NET_RAW` or root ( [code] `conn_linux.go` `apply`, `sendFile`, `spliceDecoy` ).
- The hop probes are ordinary TCP sockets with a TTL: `unix.Socket(...)` + `connect`, closed with `SO_LINGER 0` ( [code] `conn_linux.go:410-520` ).
- Inside a `VpnService`, those probe sockets must be `protect()`ed or they would take the TUN and loop. PattNG passes Xray's dialer `Controller`s into `decoy.NewConn(..., controllers)`, and `measureHop` runs them on every probe fd ( [code] `system_dialer.go:84`, `conn_linux.go` `probeFD`; the protector itself: `V2rayNG/app/src/main/java/com/v2ray/ang/service/CoreVpnService.kt:134` `return protect(socket)` ).
- Android also reports `EACCES` for `IP_OPTIONS` on some versions; then `auto-ipopt` falls back or the connection is sent unchanged ( [code] `conn_linux.go` `pickDrop`, `unchanged` ).
- ABI: it is Linux-only Go code, so it builds for every Android ABI, but the fork is compiled with `gomobile` in PattNG just like any other Xray code (no extra native piece).

### 8.5 Dependencies, permissions, licences, portability

| Item | Value |
| --- | --- |
| Size | `decoy` package ≈ 859 ( `conn_linux.go` ) + 533 ( `decoy.go` ) + 247 ( `hops.go` ) + 12 + tests lines; `dialmode*.go` ≈ 600 lines; the parser/hooks in `system_dialer.go` and `transport_sockopt.go` |
| Go deps | `golang.org/x/sys/unix` only (already an AROPL dependency, `core/go.mod:9` ) |
| Android permissions | none beyond `VpnService`; the protector is the app's own `protect()` |
| Xray licence | **MPL-2.0** ( [code] `xrayfork/LICENSE:1` ). PattNG itself is **GPL-3.0** ( `pattng/LICENSE` ), and AROPL is GPL-3.0. MPL-2.0 files may be combined into a GPL-3.0 work; keep the MPL notice and the file headers. |
| Authorship to keep | the release body credits **@parsa222**; keep the commit credit in the copied files' header comment |
| minSdk | no limit; the syscalls used exist since Android 5 ( **[assumed]**; the code has no API guard ) |
| Port effort | the parsers and the plan builder ( `dialmode.go`, `decoy/decoy.go`, `hops.go` ) are plain Go and can be lifted with small changes; the socket half ( `conn_linux.go` ) needs `syscall.RawConn`, so it fits a `net.Conn` wrapper, not AROPL's current `utls` call shape (see §8.6 ) |

### 8.6 Can it apply to AROPL's transports?

| AROPL path | Applies? | Why |
| --- | --- | --- |
| Mozilla H2 (TCP/TLS 443) | **yes**, in principle | it is a TCP connection whose first write is a whole ClientHello. Today AROPL writes that hello through uTLS ( [code] `core/internal/proxy/upstream_tls.go:199-260` ), so the wrapper must sit **under** uTLS and must know the exact hello bytes before they are written. uTLS writes through the `net.Conn`, so a `decoyConn` around the raw socket sees the bytes — but it cannot rewrite `real` in place unless the length matches the decoy, which the plan handles by splitting the write. **[unknown]** the interaction with uTLS's internal buffering: needs a test that captures the first two writes. |
| Mozilla H1 (TCP/TLS 443) | **yes**, same shape, one connection per tunnel, so the cost is one decoy per tunnel | [code] `upstream_h1.go` `dial` |
| Mozilla H3 (QUIC) | **no** | UDP; there is no TCP write to swap. A different technique (QUIC Initial padding / decoy) would be needed. |
| WARP MASQUE over H2 | **yes**, if Aether does it, not AROPL | Aether's own TCP connection to the gateway. PattNG's Aether is a fork of the same Aether: check whether `aether/src/tls.rs` already has a decoy/sni option. **[unknown]** — the clone read here has `sni.rs` for `--masque-sni` only, and grep finds no `decoy`/`spoof` in `aether/src`. So: **PattNG's Aether fork does not do SNI spoofing today**; WARP's masque SNI is a plain alternate SNI, not a decoy. |
| WARP WireGuard (`--wg`) | **no** | UDP 2408, no TLS. |
| Upstream proxy chaining (SOCKS5/HTTP) | **no**, not through the chain | the TLS is to Mozilla's server *through* the proxy; the decoy would have to be sent by the proxy, not by us. Unless the chain ends in a raw socket we own (it does not: `resolver.UpstreamProxy` dials through a proxy). |
| The user's own relay (`network.api_relay`) | **yes** in principle (TCP/TLS), but it carries the control plane, not user traffic; low value |

### 8.7 Known failure modes

| Failure | Effect | Evidence |
| --- | --- | --- |
| TTL too high | the decoy reaches the server; the handshake then answers the decoy's session ID; the client aborts that one connection and lowers the TTL | [code] `conn_linux.go:280-300` |
| A middlebox that reassembles and reads **both** ClientHellos | the real SNI is read second; the trick fails | [doc] XTLS #5969 item 2 warns about this for the weaker variant |
| A middlebox that drops on the first ClientHello's SNI | good: that is the point | [assumed] |
| IPv6 | TTL uses the hop limit; IP options do not work; `auto-ipopt` falls back to TTL only, and a fixed `ipopt` fails | [code] `hops.go` `usable`, `conn_linux.go` `apply` |
| Broken TTL measurement (mark, device or local IP cannot be copied) | no decoy; the connection is sent unchanged (or refused under `strict` ) | [code] `conn_linux.go:410-470` |
| `tcpFastOpen` or MPTCP on the socket | the feature refuses to run | [code] `conn_linux.go:66-80` |
| A first write split by a fragment mask | no decoy | [code] `dialmode.go:70` |
| Cost | ~12 extra SYNs per new server path (not per connection: cached 6 h, [code] `hops.go` `ttlLifetime`), a 5 ms–500 ms settle wait per first write, a 3 s verdict watcher goroutine per connection, plus `TCP_INFO` polling every 1–100 ms | [code] `conn_linux.go` constants, `hops.go` |
| Battery | the verdict watcher wakes every ≤100 ms up to 3 s **per new connection**; on a browser opening 30 connections that is 30 wakeups. **[assumed]** measurable but not measured here |
| MTU | none: nothing is added to the stream (the swap keeps the length) | [code] `decoySend` length check |

## 9. What is not checked

- No device test on any Iranian operator. Every "blocked"/"works" row above is either code or a document, and rows marked **[unknown]** must be measured (see the manual test plan in SPEC.md).
- The exact argument list of the pinned Aether v2.5.0 build (`CluvexStudio`) is not verified. `--wg`, `--protocol`, `--handshake-via`, `--opener stun` are documented in the `patterniha` v2.5.0 tag.
- Whether Aether's h2 MASQUE leg carries UDP capsules or TCP only.
- Whether the `decoyConn` wrapper composes cleanly under uTLS in AROPL's call shape (SPEC.md asks for a test with a fake connector).
