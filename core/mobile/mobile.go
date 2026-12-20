// Package mobile is the gomobile entry point of the core: the Android app
// (and later other app shells) starts and stops the same daemon the
// desktop binary runs, with the data folder the app chooses. The app then
// talks to it through the dashboard's HTTP API on loopback, as the desktop
// tray does.
//
// Build: gomobile bind -target=android -androidapi 24 -o ../app/android/app/libs/core.aar ./mobile
package mobile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
	"github.com/armanlife/arman-vpn-client/core/internal/netfinger"
	"github.com/armanlife/arman-vpn-client/core/internal/netstate"
	"github.com/armanlife/arman-vpn-client/core/internal/securefile"
	"github.com/armanlife/arman-vpn-client/core/internal/service"
	"github.com/armanlife/arman-vpn-client/core/internal/tun"
	"github.com/armanlife/arman-vpn-client/core/internal/warp"
)

var (
	mu      sync.Mutex
	running *service.Daemon
	done    chan struct{}
	// tunConfigFile is hev-socks5-tunnel's configuration (TunConfig).
	tunConfigFile string
	// runDir is the running daemon's data folder.
	runDir string
	// stopErr and stoppedAt are why and when the daemon last stopped by
	// itself (Run returned without Stop).
	stopErr   error
	stoppedAt time.Time
	// userProxy is whether the user's proxy listener opens (SetProxyListener).
	userProxy = true
)

// restartPause is how soon after stopping by itself the core may start
// again: the app asks to start it on every poll, and a start that fails
// at once (its port taken) would otherwise loop.
const restartPause = 5 * time.Second

// What hev-socks5-tunnel waits for (tun2socksConfig), in milliseconds.
const (
	// tunConnectTimeout bounds a connection through the proxy, which may first
	// wake and connect to Mozilla.
	tunConnectTimeout = 60_000
	// tunIdleTimeout closes a TCP connection that carried nothing for a day: an
	// app's long quiet connection (a messenger's) stays, as the proxy has no
	// limit of its own (config.IdleTimeout). hev's default is 5 minutes.
	tunIdleTimeout = 24 * 60 * 60 * 1000
	// tunUDPIdleTimeout closes a UDP flow without packets for this long, as the
	// proxy does (udpFlowIdle).
	tunUDPIdleTimeout = 2 * 60 * 1000
)

// tunMaxSessions is how many connections and UDP flows hev-socks5-tunnel keeps.
// Beyond it the one idle longest ends, before the core's TUN listener reaches its
// limit (service.tunMaxConnections) and refuses the new one: a flow refused by
// the VPN's rule takes a place until tunUDPIdleTimeout, and an app sending to
// many peers would otherwise fill them.
const tunMaxSessions = 3000

// tunCacheSize is how many names the library maps at once; it must fit in one
// fakeSlice (2^14 - 1, hev refuses more).
const tunCacheSize = 10000

// Start runs the daemon with its data in dataDir (created when missing),
// with the proxy on or off (SetOn). It returns once the daemon is started;
// Run continues in the background.
// SetTimeZone sets the core's local time to the phone's: Go on Android does
// not read the phone's time zone and keeps UTC, so a day (the data usage,
// the logs) would start at UTC midnight (03:30 in Tehran). name is the IANA
// zone (Asia/Tehran), found in Android's own time zone data; offsetSeconds,
// the zone's offset now, stands in when it is not there.
func SetTimeZone(name string, offsetSeconds int32) {
	if loc, err := time.LoadLocation(name); err == nil {
		time.Local = loc
		return
	}
	time.Local = time.FixedZone(name, int(offsetSeconds))
}

// SetWarpEngine tells the core where the WARP engine is: the app's native
// library folder's libaether.so. Called before Start; an empty path, or a
// file that is not there, leaves WARP unavailable.
func SetWarpEngine(path string) { warp.SetBinary(path) }

func Start(dataDir string, on bool) error {
	mu.Lock()
	defer mu.Unlock()
	if running != nil {
		return errors.New("already running")
	}
	if stopErr != nil && time.Since(stoppedAt) < restartPause {
		return fmt.Errorf("the core stopped a moment ago: %w", stopErr)
	}
	paths, err := service.ResolveDataPaths(dataDir)
	if err != nil {
		return err
	}
	// The token of an earlier run would let the app trust whatever answers
	// on the API port before this run has bound it; Run writes a new one
	// once it has.
	_ = os.Remove(paths.LocalToken)
	tunConfigFile = filepath.Join(paths.Dir, "tun2socks.yml")
	_ = os.Remove(tunConfigFile)
	tunSliceFile = filepath.Join(paths.Dir, "tun-slice")
	tunStarts = loadTunStarts(tunSliceFile)
	// What the app's in-app updates of 1.0.6 downloaded: nothing removes it
	// now that the app no longer installs updates.
	_ = os.RemoveAll(filepath.Join(paths.Dir, "update"))
	if err := useAndroidRoots(paths.Dir); err != nil {
		return err
	}
	if err := neverSleep(paths.Config); err != nil {
		return err
	}
	checkPidfd()
	crashes := catchCrashes(paths.Dir)
	previous := startDiagnostics(paths.Dir, paths.LogDir)
	d, err := service.NewDaemon(paths, false)
	if err != nil {
		stopDiagnostics(paths.Dir)
		return err
	}
	logCrashes(crashes)
	logDiagnostics(previous)
	runDir = paths.Dir
	// Each Android user gets its own listener, protected by its local token.
	d.UsePrivateDashboard()
	d.SetUserProxy(userProxy)
	if !on {
		d.Off()
	}
	running, done = d, make(chan struct{})
	stopErr = nil
	finished := done
	go func() {
		defer close(finished)
		err := d.Run()
		// Run ended by itself (it could not start, for one): the core no
		// longer runs, so Running says so and Start may try again after
		// restartPause.
		mu.Lock()
		if running == d {
			running, done = nil, nil
			if err == nil {
				err = errors.New("the service ended")
			}
			stopErr, stoppedAt = err, time.Now()
			logx.Error("the core stopped err=%s", logx.Err(err))
			stopDiagnostics(paths.Dir)
		}
		mu.Unlock()
	}()
	return nil
}

// Stop shuts the daemon down and waits for it (bounded by the daemon).
func Stop() {
	StopTun()
	mu.Lock()
	d, finished := running, done
	running, done = nil, nil
	mu.Unlock()
	if d == nil {
		return
	}
	d.Shutdown()
	// Shutdown waits up to 15s itself; Run returning may hang beyond it, and
	// the app must not wait forever for it.
	select {
	case <-finished:
	case <-time.After(15 * time.Second):
		logx.Warn("the core did not end within 15s of its shutdown")
	}
	stopDiagnostics(runDir)
}

// SetProxyListener opens the local proxy (127.0.0.1:10810) for other apps,
// or keeps it closed: the app keeps it closed in VPN mode, where the VPN
// reaches the core through its own listener with a random password, so
// no app on the phone (one left out of the VPN either) finds an open proxy.
// A proxy the user shares with other devices (0.0.0.0) stays open anyway
// (service.sharedListen). It holds for later starts too.
func SetProxyListener(open bool) {
	mu.Lock()
	userProxy = open
	d := running
	mu.Unlock()
	if d != nil {
		d.SetUserProxy(open)
	}
}

// Note writes what the app saw into the core's log ("android: ..."): the
// device, the memory warnings Android sends, the VPN service's end, so a log
// shows what happened around a run that ended.
func Note(message string) { logx.Info("android: %s", message) }

// SetOn turns the proxy on or off; the daemon and its API keep running.
func SetOn(on bool) {
	mu.Lock()
	d := running
	mu.Unlock()
	if d != nil {
		d.SetOn(on)
	}
}

// Connect turns the proxy on and tries to reach Mozilla within a minute.
func Connect() {
	mu.Lock()
	d := running
	mu.Unlock()
	if d != nil {
		d.Connect()
	}
}

// IsOn reports whether the proxy is on; false once the core gave up a
// connect, which the app then turns off with its VPN.
func IsOn() bool {
	mu.Lock()
	d := running
	mu.Unlock()
	return d != nil && d.IsOn()
}

// ConnectPending keeps the Android notification in its connecting state
// during the core's explicit connection attempts.
func ConnectPending() bool {
	mu.Lock()
	d := running
	mu.Unlock()
	return d != nil && d.ConnectPending()
}

// NetworkChanged tells the core about Android's network: connected or
// not, after a change (Daemon.NetworkChanged). The state is kept even while
// no core runs, for the next one.
func NetworkChanged(connected bool) {
	mu.Lock()
	d := running
	mu.Unlock()
	if d != nil {
		d.NetworkChanged(connected)
		return
	}
	netstate.Report(connected)
}

// SetNetworkIdentity tells the core about the phone's network: "cellular",
// "wifi", "ethernet" or "" (unknown), the 5-digit MCC+MNC ("43235" for
// Irancell, "" when unknown), and the display name of the operator ("" when
// unknown). The Kotlin side calls it before Start and on every network
// change (CoreService.reportIdentity). It is kept for the dashboard and for
// Smart Route's memory key, and never leaves the process.
func SetNetworkIdentity(kind, mccmnc, operator string) {
	netfinger.Set(netfinger.Identity{Kind: kind, MCCMNC: mccmnc, Operator: operator})
}

// NetworkIdentity is the identity SetNetworkIdentity last set, as
// "kind|mccmnc|operator" ("||" when unknown): gomobile binds one return
// value, not three.
func NetworkIdentity() string {
	id := netfinger.Get()
	return id.Kind + "|" + id.MCCMNC + "|" + id.Operator
}

// LastError is why the core last stopped by itself, or "".
func LastError() string {
	mu.Lock()
	defer mu.Unlock()
	if stopErr == nil {
		return ""
	}
	return stopErr.Error()
}

// DashboardAddress is the local API's address, or empty until it is ready.
func DashboardAddress() string {
	mu.Lock()
	d := running
	mu.Unlock()
	if d == nil {
		return ""
	}
	return d.PrivateDashboardAddress()
}

// DirectApps lists, one per line, the apps of the routing region that the
// VPN leaves out (Daemon.DirectApps).
func DirectApps() string {
	mu.Lock()
	d := running
	mu.Unlock()
	if d == nil {
		return ""
	}
	return strings.Join(d.DirectApps(), "\n")
}

// Confirmed is the core's one "connected" rule (Daemon.Confirmed); the
// notification and the widget show "Connecting" until it holds, as the app
// does.
func Confirmed() bool {
	mu.Lock()
	d := running
	mu.Unlock()
	return d != nil && d.Confirmed()
}

// ExitCountry is the country code the traffic leaves from, or "" while it
// is unknown (Daemon.ExitCountry).
func ExitCountry() string {
	mu.Lock()
	d := running
	mu.Unlock()
	if d == nil {
		return ""
	}
	return d.ExitCountry()
}

// ProxyAddress is where apps on this phone reach the proxy, such as
// 127.0.0.1:10810 (Daemon.ProxyEndpoint); "" when the core does not run or
// its proxy does not listen (off, waiting, failed, restarting).
// The notification shows it in proxy mode.
func ProxyAddress() string {
	mu.Lock()
	d := running
	mu.Unlock()
	if d == nil {
		return ""
	}
	addr, _, _ := d.ProxyEndpoint()
	return addr
}

// neverSleep sets proxy.idle_sleep to 0 in the config at path: the phone
// keeps its connection to Mozilla open while it is on (the user turned the
// whole phone's VPN on), and the app does not offer the setting there.
func neverSleep(path string) error {
	cfg, _, err := config.Load(path)
	if err != nil {
		return err
	}
	if cfg.Proxy.IdleSleep == 0 {
		return nil
	}
	cfg.Proxy.IdleSleep = 0
	return config.Save(path, cfg)
}

// Speed is the proxy's current speed in bytes per second, "down,up" (a
// few seconds' average); "0,0" while it is off. The notification shows it
// when the user asked for it.
func Speed() string {
	mu.Lock()
	d := running
	mu.Unlock()
	if d == nil {
		return "0,0"
	}
	down, up := d.Speed()
	return strconv.FormatInt(down, 10) + "," + strconv.FormatInt(up, 10)
}

// Running reports whether the daemon was started and not stopped.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return running != nil
}

// TunMTU is tun.mtu, the VPN interface's MTU the user chose, or 0 for the
// app's own; the app sets its VPN to it (CoreService.kt), and TunConfig
// uses it too.
func TunMTU() int32 {
	mu.Lock()
	defer mu.Unlock()
	if running == nil {
		return 0
	}
	return int32(running.TunMTU())
}

// TunConfig makes the VPN's way into the core, for a device of the given MTU:
// it opens the core's TUN listener, which the proxy's rules for the VPN apply
// to, and writes the configuration of hev-socks5-tunnel, the C library that
// turns the VPN's packets into SOCKS5 connections. It returns the file's path;
// the app runs the library with it (Tun2Socks.kt). The app must exclude itself
// from the VPN, so the core's own connections do not loop back into it.
func TunConfig(mtu int32) (string, error) {
	if m := TunMTU(); m > 0 {
		mtu = m
	}
	mu.Lock()
	defer mu.Unlock()
	d := running
	if d == nil {
		return "", errors.New("the core does not run")
	}
	addr, user, password, err := d.OpenTunListener()
	if err != nil {
		return "", err
	}
	config, err := tun2socksConfig(mtu, addr, user, password, tunStarts)
	if err != nil {
		return "", err
	}
	tunStarts++
	saveTunStarts(tunSliceFile, tunStarts)
	if err := securefile.WritePrivate(tunConfigFile, []byte(config)); err != nil {
		return "", err
	}
	return tunConfigFile, nil
}

// StopTun closes what TunConfig made; the app has stopped the library.
func StopTun() {
	mu.Lock()
	d, file := running, tunConfigFile
	mu.Unlock()
	if d != nil {
		d.CloseTunListener()
	}
	if file != "" {
		_ = os.Remove(file)
	}
}

// tunStarts counts the tunnels TunConfig made (under mu). It goes on from
// the last process's count (tunSliceFile, read in Start): starting at 0 each
// time gave the first tunnel after every app restart the same slice, where a
// fake address an app still holds (TikTok, Facebook keep them) now stands for
// another name, and the app reached the wrong host.
var (
	tunStarts    uint32
	tunSliceFile string
)

// loadTunStarts is the count saved in file, or a random one without it: either
// way not 0 after every start.
func loadTunStarts(file string) uint32 {
	data, err := os.ReadFile(file)
	if err == nil {
		if n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 32); err == nil {
			return uint32(n)
		}
	}
	return rand.Uint32()
}

func saveTunStarts(file string, n uint32) {
	if err := securefile.WritePrivate(file, []byte(strconv.FormatUint(uint64(n), 10))); err != nil {
		logx.Warn("saving the TUN slice failed err=%s", logx.Err(err))
	}
}

// fakeSlice is the n-th tunnel's part of the fake range: one of its eight /18s
// in turn. The library's map starts empty each time, so an address an app
// cached from the last tunnel falls outside the new part: the library passes
// it on as an address, the core serves it by its TLS hello's name or refuses
// it as a forgotten fake (proxy.serveForgottenFake), instead of reaching
// whatever name the address means now.
func fakeSlice(n uint32) (network, netmask string) {
	network, _ = tun.FakeNet()
	a := net.ParseIP(network).To4()
	binary.BigEndian.PutUint32(a, binary.BigEndian.Uint32(a)+n%8<<14)
	return a.String(), "255.255.192.0"
}

// tun2socksConfig is the library's configuration for the n-th tunnel. DNS sent
// to the VPN's server (CoreService.kt) is answered by the library with fake
// addresses, from a part (fakeSlice) of the range the core knows as such
// (tun.IsFake), and a connection to one reaches the proxy with the name it
// stands for. pipeline: it sends the SOCKS5 handshake
// in one go; otherwise the kernel holds each of its first two messages for 200
// ms (MSG_MORE), which every new connection would wait for.
func tun2socksConfig(mtu int32, listener, user, password string, n uint32) (string, error) {
	host, port, err := net.SplitHostPort(listener)
	if err != nil {
		return "", err
	}
	network, netmask := fakeSlice(n)
	return fmt.Sprintf(`tunnel:
  mtu: %d
socks5:
  address: '%s'
  port: %s
  udp: udp
  pipeline: true
  username: '%s'
  password: '%s'
mapdns:
  address: 172.19.0.2
  port: 53
  network: %s
  netmask: %s
  cache-size: %d
misc:
  connect-timeout: %d
  tcp-read-write-timeout: %d
  udp-read-write-timeout: %d
  max-session-count: %d
`, mtu, host, port, user, password, network, netmask, tunCacheSize, tunConnectTimeout, tunIdleTimeout, tunUDPIdleTimeout, tunMaxSessions), nil
}
