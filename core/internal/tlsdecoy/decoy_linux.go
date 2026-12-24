// Copyright (c) 2026 parsa222 and the PattNG contributors.
// Ported from patterniha/xray-core transport/internet/decoy (MPL-2.0),
// commit 5db20fafccfbe98c9209d330e64dbdefe3983c35.
// This file is distributed under the Mozilla Public License 2.0; see
// LICENSE-MPL-2.0 in this folder. Source: https://github.com/patterniha/xray-core
// Changes: the Xray logging is replaced by logx, the Xray connection
// interfaces (TcpMaskConn, Splice) are left out, and the MD5 drop mode is
// not ported (see LICENSE-MPL-2.0 notes).

//go:build linux

package tlsdecoy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/armanlife/arman-vpn-client/core/internal/hellosplit"
	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// decoyVerdictWait: a server that sent nothing this long after the decoy counts as failed.
var decoyVerdictWait = 3 * time.Second

// decoyQueueWait bounds how long the decoy may wait in the socket's queue
// before the swap gives up and the connection is closed.
const (
	decoyQueueWait = time.Second
	decoyPoll      = time.Millisecond
	decoyAckWait   = 5 * time.Second
	decoySettle    = 5 * time.Millisecond
	// a lost SYN inflates the handshake's round trip to over a second: don't wait that long
	decoySettleMost = 500 * time.Millisecond
	// tried when no TTL of hopCoarse completes
	hopLast = 30
	// per-flow load balancing gives one server several path lengths (LTE: 14..17 while
	// ICMP says 17): two flows per TTL in the fine round find the short path more often
	hopFineTries = 2
	// a round waits at most this long, and hopGrace at least for a lower TTL after the first
	hopWait  = 2500 * time.Millisecond
	hopGrace = 20 * time.Millisecond
)

// hopCoarse is the first round of the hop search: one SYN each. The second round probes
// every TTL between the lowest that completed and the one before it.
var hopCoarse = []int{4, 6, 12, 20, 24}

var ipOptionNops = []byte{1, 1, 1, 1}

// available: the swap needs Linux sockets (Android is Linux here).
const available = true

// decoyConn is a TCP connection whose first write goes out with a decoy
// ClientHello in front, which dies before the server; the kernel's
// retransmission then carries the real bytes.
type decoyConn struct {
	net.Conn
	opt  *decoyOption
	ipv6 bool
	ctx  context.Context
	// phase: 0 before the first write, 1 until the write after it, then 2
	phase atomic.Int32
	key   string
	// reachCooldownReported lets each HRR flight update its TTL while counting this connection once.
	reachCooldownReported atomic.Bool
	// localClosed distinguishes caller cancellation from a peer-side failure.
	localClosed atomic.Bool
	// sid is the decoy ClientHello's session ID while the server's answer is unchecked;
	// atomic because a proxy may Read on another goroutine than it Writes
	sid atomic.Pointer[decoyAttempt]
}

// decoyAttempt's kind, used, end, and sid are immutable after send; each HRR flight has its own watcher state.
type decoyAttempt struct {
	kind      dropMode
	used, end int
	sid       []byte
	// outcomeMu prevents a reach report from being followed by a verdict reset.
	outcomeMu            sync.Mutex
	reported             atomic.Bool
	sidResolved          bool
	sidIndeterminate     bool
	verdictWorkedPending bool
	sidReadBuf           []byte
}

// newDecoyConn wraps conn, whose first write is a ClientHello, so a decoy
// goes out first. A connection this build cannot swap on (no socket, TCP
// fast open, MPTCP) is returned as it is, unless the plan is strict.
func newDecoyConn(conn net.Conn, opt *decoyOption) (net.Conn, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil, errors.New("the decoy needs the TCP connection itself")
	}
	if raw, err := sc.SyscallConn(); err == nil {
		fastOpen, protocol := 0, 0
		_ = raw.Control(func(fd uintptr) {
			fastOpen, _ = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT)
			protocol, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
		})
		if fastOpen != 0 {
			return nil, errors.New("the decoy can't be combined with tcpFastOpen")
		}
		// an MPTCP socket takes no IP_TTL or IP_OPTIONS
		if protocol == unix.IPPROTO_MPTCP {
			return nil, errors.New("the decoy can't be combined with tcpMptcp")
		}
	}
	c := &decoyConn{Conn: conn, opt: opt, ipv6: isIPv6(conn.RemoteAddr()), ctx: context.Background()}
	if opt.mode == dropAuto {
		// measured at the first write, once it is known to hold a ClientHello: a plain HTTP
		// or split first write sends no decoy and needs no probes
		c.key = ttlKey(conn.LocalAddr(), conn.RemoteAddr())
	}
	return c, nil
}

// autoTTL measures the server's hop once per path and keeps it in the cache.
func (c *decoyConn) autoTTL() int {
	return ttls.decoyTTL(c.key, func() int {
		hop := 0
		addr, _ := c.RemoteAddr().(*net.TCPAddr)
		if raw, err := c.Conn.(syscall.Conn).SyscallConn(); err == nil && addr != nil {
			hop = measureHop(c.ctx, raw, addr, c.ipv6, c.opt.controllers)
		}
		logx.Info("SNI spoof: server hop %d for %s", hop, c.key)
		return hop
	})
}

func isIPv6(addr net.Addr) bool {
	a, ok := addr.(*net.TCPAddr)
	return ok && a.IP.To4() == nil
}

func (c *decoyConn) RawConn() net.Conn { return c.Conn }

func (c *decoyConn) Close() error {
	c.localClosed.Store(true)
	return c.Conn.Close()
}

func (c *decoyConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, errors.New("decoyConn: the underlying connection is not a syscall.Conn")
}

func (c *decoyConn) Write(p []byte) (int, error) {
	if c.phase.CompareAndSwap(0, 1) {
		return c.spoof(p, 0)
	}
	if c.phase.Load() == 1 && !isChangeCipherSpec(p) {
		c.phase.Store(2)
		// the second ClientHello, after a HelloRetryRequest
		if at := secondHelloAt(p); at >= 0 {
			return c.spoof(p, at)
		}
	}
	return c.Conn.Write(p)
}

// unchanged sends p as it is, or with "strict" closes the connection.
func (c *decoyConn) unchanged(p []byte, why string) (int, error) {
	if c.opt.strict {
		c.Conn.Close()
		return 0, fmt.Errorf("decoy strict: connection to %s closed, %s", c.RemoteAddr(), why)
	}
	logx.Warn("SNI spoof: %s for %s, sent unchanged", why, c.RemoteAddr())
	return c.Conn.Write(p)
}

// spoof sends p with a decoy for the ClientHello at p[skip:].
func (c *decoyConn) spoof(p []byte, skip int) (int, error) {
	plan, ok, err := buildDecoyPlan(p[skip:], c.opt)
	if err != nil {
		return 0, err
	}
	if !ok && plan.how != "" {
		return c.unchanged(p, plan.how)
	}
	if !ok {
		return c.unchanged(p, "the write is no whole TLS ClientHello with a server name (a mask above split or prefixed it?)")
	}
	fallback := strings.Contains(plan.how, "(")
	if fallback && c.opt.strict {
		return c.unchanged(p, "the decoy would be "+plan.how)
	}
	plan.pre = append(p[:skip:skip], plan.pre...)
	sc, isSyscall := c.Conn.(syscall.Conn)
	if !isSyscall {
		return 0, errors.New("the decoy needs a socket")
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return 0, err
	}
	addr, _ := c.RemoteAddr().(*net.TCPAddr)
	drop := c.pickDrop()
	if !drop.usable(c.ipv6) {
		return c.splitWithoutDecoy(p, skip)
	}
	start := tcpInfo(raw)
	sent := 0
	if len(plan.pre) > 0 {
		n, err := c.Conn.Write(plan.pre)
		sent += n
		if err != nil {
			return sent, err
		}
	}
	attempt := &decoyAttempt{kind: drop.kind, used: drop.ttl, end: len(plan.pre) + len(plan.real)}
	if c.opt.mode == dropAuto && drop.kind == dropTTL {
		// set before the send: the answer can arrive before decoySend returns
		if sid := helloSessionID(plan.decoy); sid != nil && !bytes.Equal(sid, helloSessionID(p)) {
			attempt.sid = sid
			c.sid.Store(attempt)
		}
	}
	if err := decoySend(raw, addr, plan.real, plan.decoy, drop, c.ipv6); err != nil {
		logx.Warn("SNI spoof: connection to %s closed: %s", c.RemoteAddr(), logx.Err(err))
		c.Conn.Close()
		return sent, err
	}
	sent += len(plan.real)
	if c.opt.mode == dropAuto {
		go c.watchDecoy(raw, start, drop, len(plan.real), attempt)
	}
	if fallback {
		logx.Warn("SNI spoof: fell back to %s for %s, decoy sent with %s", plan.how, c.RemoteAddr(), drop)
	} else {
		logx.Debug("SNI spoof: %s decoy sent with %s to %s", plan.how, drop, c.RemoteAddr())
	}
	if len(plan.tail) > 0 {
		n, err := c.Conn.Write(plan.tail)
		sent += n
		if err != nil {
			return min(sent, len(p)), err
		}
	}
	return len(p), nil
}

func (c *decoyConn) splitWithoutDecoy(p []byte, skip int) (int, error) {
	if c.opt.strict {
		return c.unchanged(p, "no way to drop the decoy is known")
	}
	mode := fallbackSplit()
	if ttls.markNoTTLLogged(c.key) {
		logx.Info("SNI spoof: no TTL for %s, using hello split %s", c.RemoteAddr(), mode)
	}
	end := skip + tlsRecordEnd(p[skip:])
	if end > len(p) {
		return c.unchanged(p, "no whole ClientHello is available for hello split")
	}
	total := 0
	if skip > 0 {
		n, err := c.Conn.Write(p[:skip])
		total += n
		if err != nil {
			return total, err
		}
		if n != skip {
			return total, io.ErrShortWrite
		}
	}
	n, err := hellosplit.WrapMode(c.Conn, mode).Write(p[skip:end])
	total += n
	if err != nil {
		return total, err
	}
	if n != end-skip {
		return total, io.ErrShortWrite
	}
	if end < len(p) {
		n, err = c.Conn.Write(p[end:])
		total += n
		if err != nil {
			return total, err
		}
		if n != len(p)-end {
			return total, io.ErrShortWrite
		}
	}
	return len(p), nil
}

func (c *decoyConn) pickDrop() decoyDrop {
	switch c.opt.mode {
	case dropTTL:
		return decoyDrop{kind: dropTTL, ttl: c.opt.ttl}
	case dropOptions:
		return decoyDrop{kind: dropOptions}
	}
	if ttl := c.autoTTL(); ttl > 0 {
		return decoyDrop{kind: dropTTL, ttl: ttl}
	}
	if c.opt.noopFallback && !c.ipv6 && ttls.optionsWork(c.key) {
		return decoyDrop{kind: dropOptions}
	}
	return decoyDrop{}
}

// decoyDrop is how one connection's decoy is dropped.
type decoyDrop struct {
	kind dropMode
	ttl  int
}

func (d decoyDrop) String() string {
	switch d.kind {
	case dropTTL:
		return "TTL " + itoa(d.ttl)
	case dropOptions:
		return "IP options"
	}
	return "nothing"
}

func (d decoyDrop) usable(ipv6 bool) bool {
	switch d.kind {
	case dropTTL:
		return d.ttl > 0
	case dropOptions:
		return !ipv6
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [3]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

type socketState struct {
	ttl int
}

func (d decoyDrop) apply(fd int, ip net.IP, ipv6 bool) (socketState, error) {
	var st socketState
	switch d.kind {
	case dropTTL:
		level, opt := ttlSockopt(ipv6)
		ttl, err := unix.GetsockoptInt(fd, level, opt)
		if err != nil {
			return st, err
		}
		st.ttl = ttl
		return st, unix.SetsockoptInt(fd, level, opt, d.ttl)
	case dropOptions:
		if ipv6 {
			return st, errors.New("IP options can't drop an IPv6 packet")
		}
		return st, unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, string(ipOptionNops))
	}
	return st, errors.New("no way to drop the decoy is known for this server")
}

func (d decoyDrop) restore(fd int, ip net.IP, ipv6 bool, st socketState) error {
	switch d.kind {
	case dropTTL:
		level, opt := ttlSockopt(ipv6)
		return unix.SetsockoptInt(fd, level, opt, st.ttl)
	case dropOptions:
		return unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, "")
	}
	return nil
}

func ttlSockopt(ipv6 bool) (level, opt int) {
	if ipv6 {
		return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return unix.IPPROTO_IP, unix.IP_TTL
}

func withDrop(raw syscall.RawConn, addr *net.TCPAddr, drop decoyDrop, ipv6 bool, send func() error) error {
	var ip net.IP
	if addr != nil {
		ip = addr.IP
	}
	waitUnsent(raw)
	var st socketState
	var ctlErr error
	if err := raw.Control(func(fd uintptr) { st, ctlErr = drop.apply(int(fd), ip, ipv6) }); err != nil {
		return err
	}
	if ctlErr != nil {
		return fmt.Errorf("failed to set up %s: %w", drop, ctlErr)
	}
	// restore at once: a retransmit must carry the swapped-in real bytes with the normal TTL
	sendErr := send()
	var rerr error
	if err := raw.Control(func(fd uintptr) { rerr = drop.restore(int(fd), ip, ipv6, st) }); err != nil {
		rerr = err
	}
	if sendErr != nil {
		return sendErr
	}
	if rerr != nil {
		return fmt.Errorf("failed to restore the socket after %s: %w", drop, rerr)
	}
	return nil
}

// Read checks the server's first answer: a TLS 1.3 ServerHello echoes the session ID of the
// ClientHello it answers, so the decoy's ID means the decoy reached the server. The client
// then aborts the handshake before watchDecoy can see the decoy acked. Another ID than the
// real one proves nothing: a TLS 1.2 server picks its own.
func (c *decoyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if attempt := c.sid.Load(); attempt != nil {
			c.resolveTTLRead(attempt, p[:n])
		}
	}
	return n, err
}

// decoyServerHelloSID returns the echoed session ID and the negotiated TLS version when known.
// A different TLS 1.2 ServerHello SID proves nothing; TLS 1.3 must echo the ClientHello SID.
func decoyServerHelloSID(b []byte) (sid []byte, complete, serverHello, tls13 bool) {
	var handshake []byte
	for len(b) > 0 {
		if len(b) < tlsRecordHeader {
			return nil, false, false, false
		}
		recordLen := int(u16(b, 3))
		recordEnd := tlsRecordHeader + recordLen
		if len(b) < recordEnd {
			return nil, false, false, false
		}
		switch b[0] {
		case tlsHandshakeRecord:
			handshake = append(handshake, b[tlsRecordHeader:recordEnd]...)
			b = b[recordEnd:]
			if len(handshake) == 0 {
				continue
			}
			if handshake[0] != 0x02 { // not a ServerHello
				return nil, true, false, false
			}
			if len(handshake) < tlsHandshakeHeader {
				continue
			}
			handshakeLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
			messageEnd := tlsHandshakeHeader + handshakeLen
			sessionIDLenAt := tlsHandshakeHeader + 2 + 32
			if messageEnd < sessionIDLenAt+1 {
				return nil, true, true, false
			}
			if len(handshake) < sessionIDLenAt+1 {
				continue
			}
			sidLen := int(handshake[sessionIDLenAt])
			sidEnd := sessionIDLenAt + 1 + sidLen
			if sidEnd > messageEnd {
				return nil, true, true, false
			}
			if len(handshake) < messageEnd {
				continue
			}
			message := handshake[:messageEnd]
			return message[sessionIDLenAt+1 : sidEnd], true, true, decoyTLS13ServerHello(message)
		case 0x14: // TLS 1.3 compatibility ChangeCipherSpec
			if b[1] != 0x03 || b[2] != 0x03 || recordLen != 1 || b[tlsRecordHeader] != 0x01 {
				return nil, false, false, false
			}
			b = b[recordEnd:]
			continue
		case 0x15: // TLS Alert: consume warnings, but fatal alerts prove no successful handshake
			alerts := b[tlsRecordHeader:recordEnd]
			if len(alerts) != 2 {
				return nil, false, false, false
			}
			if alerts[0] != 1 { // fatal or unknown level: remain indeterminate
				return nil, false, false, false
			}
			b = b[recordEnd:]
			continue
		default:
			return nil, false, false, false
		}
	}
	return nil, false, false, false
}

func decoyTLS13ServerHello(message []byte) bool {
	messageEnd := tlsHandshakeHeader + int(message[1])<<16 + int(message[2])<<8 + int(message[3])
	if len(message) != messageEnd {
		return false
	}
	sidLenAt := tlsHandshakeHeader + 2 + 32
	if messageEnd <= sidLenAt {
		return false
	}
	pos := sidLenAt + 1 + int(message[sidLenAt])
	if pos+3 > messageEnd {
		return false
	}
	pos += 3 // cipher suite and compression method
	if pos+2 > messageEnd {
		return false
	}
	extensionsEnd := pos + 2 + int(u16(message, pos))
	if extensionsEnd != messageEnd {
		return false
	}
	pos += 2
	foundVersion, isTLS13 := false, false
	for pos < extensionsEnd {
		if pos+4 > extensionsEnd {
			return false
		}
		extensionType, extensionLen := u16(message, pos), int(u16(message, pos+2))
		pos += 4
		if extensionLen > extensionsEnd-pos {
			return false
		}
		if extensionType == 0x002b {
			if foundVersion || extensionLen != 2 {
				return false
			}
			foundVersion = true
			isTLS13 = u16(message, pos) == 0x0304
		}
		pos += extensionLen
	}
	return foundVersion && isTLS13
}

func (c *decoyConn) resolveTTLRead(attempt *decoyAttempt, data []byte) {
	attempt.outcomeMu.Lock()
	defer attempt.outcomeMu.Unlock()
	if attempt.sidResolved {
		return
	}
	attempt.sidReadBuf = append(attempt.sidReadBuf, data...)
	sid, complete, serverHello, tls13 := decoyServerHelloSID(attempt.sidReadBuf)
	if !complete {
		return
	}
	attempt.sidResolved = true
	attempt.sidReadBuf = nil
	c.sid.CompareAndSwap(attempt, nil)
	reached := serverHello && bytes.Equal(sid, attempt.sid)
	attempt.sidIndeterminate = serverHello && !reached && !tls13
	if reached {
		logx.Warn("SNI spoof: %s answered the decoy ClientHello, its TTL is too high", c.RemoteAddr())
		c.reportReachedLocked(attempt, dropTTL)
	}
	if attempt.verdictWorkedPending {
		if !attempt.reported.Load() && !attempt.sidIndeterminate {
			ttls.worked(c.key)
		}
		attempt.verdictWorkedPending = false
	}
}

// reportReached tells the TTL cache, once per decoy flight, that the decoy sent with kind got
// to the server: a TTL is lowered, IP options are not used on this path again.
func (c *decoyConn) reportReached(attempt *decoyAttempt, kind dropMode) {
	if attempt == nil {
		return
	}
	attempt.outcomeMu.Lock()
	defer attempt.outcomeMu.Unlock()
	c.reportReachedLocked(attempt, kind)
}

func (c *decoyConn) reportReachedLocked(attempt *decoyAttempt, kind dropMode) {
	if !attempt.reported.CompareAndSwap(false, true) {
		return
	}
	if c.key == "" {
		return
	}
	switch kind {
	case dropTTL:
		attempt.verdictWorkedPending = false
		if ttls.reached(c.key, attempt.used) && c.reachCooldownReported.CompareAndSwap(false, true) {
			ttls.reachedNetwork(c.key)
		}
	case dropOptions:
		ttls.optionsReached(c.key)
	}
}

type outcome int

const (
	outcomeDropped outcome = iota
	outcomeReached
)

func (o outcome) String() string {
	return [...]string{"dropped before the server", "reached the server"}[o]
}

func classify(before, after *unix.TCPInfo) outcome {
	if after.Bytes_retrans == before.Bytes_retrans && after.Total_retrans == before.Total_retrans {
		return outcomeReached
	}
	return outcomeDropped
}

// decoyTrace lets a test see the order of the swap without root: "decoy"
// before the kernel is given the decoy, "real" before its pages take the
// real bytes. Nil in a running program.
var decoyTrace func(event string)

func trace(event string) {
	if decoyTrace != nil {
		decoyTrace(event)
	}
}

// decoySend sends decoy on the socket with drop, waits until the kernel has
// sent it, then puts real in the same memory: the queued pages are
// overwritten, so the retransmission of the lost decoy carries real. That is
// the zero-copy part: nothing is copied on the wire, only into the pages the
// queue still holds.
func decoySend(raw syscall.RawConn, addr *net.TCPAddr, real, decoy []byte, drop decoyDrop, ipv6 bool) error {
	if len(real) != len(decoy) || len(real) == 0 {
		return errors.New("internal error, the decoy and the real bytes differ in length")
	}
	buf, err := newDecoyBuffer(decoy)
	if err != nil {
		return err
	}
	defer buf.close()
	// the decoy may still wait in a queue after the socket's memory is released (a virtual
	// link, a shaper). The handshake crossed the same queues: its round trip plus the
	// kernel's variation estimate covers them (the round trip alone lost 2 of 3 under load).
	settle := decoySettle
	if info := tcpInfo(raw); info != nil {
		settle = min(max(settle, time.Duration(info.Rtt+info.Rttvar)*time.Microsecond), decoySettleMost)
	}
	return withDrop(raw, addr, drop, ipv6, func() error {
		trace("decoy")
		if err := buf.send(raw); err != nil {
			return err
		}
		if !waitSent(raw, settle) {
			// still queued: overwritten now, the real bytes would leave with the decoy's TTL
			return fmt.Errorf("the decoy was not sent within %s, connection closed", decoyQueueWait)
		}
		trace("real")
		copy(buf.mem, real)
		return nil
	})
}

// decoyBuffer holds the decoy in pages the queued skb keeps referencing: a memfd sent with
// sendfile, or, where memfd_create fails, shared anonymous memory spliced through a pipe.
type decoyBuffer struct {
	mem   []byte
	memfd int
	pipe  [2]int
}

var (
	decoyNoMemfd     atomic.Bool
	decoyMemfdCreate = unix.MemfdCreate
)

func newDecoyBuffer(decoy []byte) (*decoyBuffer, error) {
	b := &decoyBuffer{memfd: -1, pipe: [2]int{-1, -1}}
	if !decoyNoMemfd.Load() {
		fd, err := decoyMemfdCreate("tlsdecoy", unix.MFD_CLOEXEC)
		if err == nil {
			b.memfd = fd
			if err = unix.Ftruncate(fd, int64(len(decoy))); err == nil {
				b.mem, err = unix.Mmap(fd, 0, len(decoy), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
			}
			if err != nil {
				b.close()
				return nil, fmt.Errorf("memfd setup failed: %w", err)
			}
			copy(b.mem, decoy)
			return b, nil
		}
		decoyNoMemfd.Store(true)
		logx.Info("SNI spoof: memfd_create failed (%s), using vmsplice", logx.Err(err))
	}
	mem, err := unix.Mmap(-1, 0, len(decoy), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, fmt.Errorf("mmap failed: %w", err)
	}
	b.mem = mem
	if err := unix.Pipe2(b.pipe[:], unix.O_CLOEXEC); err != nil {
		b.close()
		return nil, fmt.Errorf("pipe failed: %w", err)
	}
	copy(b.mem, decoy)
	return b, nil
}

func (b *decoyBuffer) send(raw syscall.RawConn) error {
	if b.memfd >= 0 {
		return sendFile(raw, b.memfd, len(b.mem))
	}
	return spliceDecoy(raw, b.pipe, b.mem)
}

func (b *decoyBuffer) close() {
	if b.mem != nil {
		_ = unix.Munmap(b.mem)
	}
	for _, fd := range []int{b.memfd, b.pipe[0], b.pipe[1]} {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
}

func sendFile(raw syscall.RawConn, in, n int) error {
	var off int64
	var serr error
	err := raw.Write(func(fd uintptr) bool {
		for off < int64(n) {
			_, e := unix.Sendfile(int(fd), in, &off, n-int(off))
			if e == unix.EAGAIN {
				return false
			}
			if e != nil {
				serr = e
				return true
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("sendfile failed: %w", serr)
	}
	return nil
}

func spliceDecoy(raw syscall.RawConn, pipe [2]int, mem []byte) error {
	iov := []unix.Iovec{{Base: unsafe.SliceData(mem)}}
	iov[0].SetLen(len(mem))
	queued, err := unix.Vmsplice(pipe[1], iov, 0)
	if err != nil {
		return fmt.Errorf("vmsplice failed: %w", err)
	}
	if queued != len(mem) {
		return fmt.Errorf("vmsplice queued %d of %d bytes", queued, len(mem))
	}
	left := len(mem)
	var serr error
	err = raw.Write(func(fd uintptr) bool {
		for left > 0 {
			n, e := unix.Splice(pipe[0], nil, int(fd), nil, left, unix.SPLICE_F_NONBLOCK)
			if e == unix.EAGAIN {
				return false
			}
			if e != nil {
				serr = e
				return true
			}
			left -= int(n)
		}
		return true
	})
	if err != nil {
		return err
	}
	if serr != nil {
		return fmt.Errorf("splice failed: %w", serr)
	}
	return nil
}

// waitSent returns once TCP sent everything queued and the driver freed every sent copy
// (SK_MEMINFO_WMEM_ALLOC back to 0). Virtual devices such as veth free it before the peer
// reads the pages, so settle follows. False: still queued after decoyQueueWait.
func waitSent(raw syscall.RawConn, settle time.Duration) bool {
	sent := waitUnsent(raw)
	deadline := time.Now().Add(decoyQueueWait)
	for wmemAlloc(raw) > 0 {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(decoyPoll)
	}
	time.Sleep(settle)
	return sent
}

func wmemAlloc(raw syscall.RawConn) int {
	var m [unix.SK_MEMINFO_VARS]uint32
	size := uint32(unsafe.Sizeof(m))
	v := -1
	_ = raw.Control(func(fd uintptr) {
		_, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.SOL_SOCKET, unix.SO_MEMINFO, uintptr(unsafe.Pointer(&m[0])), uintptr(unsafe.Pointer(&size)), 0)
		if e == 0 {
			v = int(m[unix.SK_MEMINFO_WMEM_ALLOC])
		}
	})
	return v
}

// waitUnsent returns once TCP has sent everything written. False: not within decoyQueueWait.
func waitUnsent(raw syscall.RawConn) bool {
	deadline := time.Now().Add(decoyQueueWait)
	for time.Now().Before(deadline) {
		unsent := 0
		var err error
		if cerr := raw.Control(func(fd uintptr) { unsent, err = unix.IoctlGetInt(int(fd), unix.SIOCOUTQNSD) }); cerr != nil || err != nil || unsent == 0 {
			return true
		}
		time.Sleep(decoyPoll)
	}
	return false
}

// watchDecoy waits until the stream is acked up to attempt.end; no retransmit by then means the
// server acked the decoy itself. Later bytes (a client's alert) may still be unacked.
func (c *decoyConn) watchDecoy(raw syscall.RawConn, before *unix.TCPInfo, drop decoyDrop, n int, attempt *decoyAttempt) {
	if before == nil {
		return
	}
	last := before
	defer func() { c.verdict(raw, before, last, attempt) }()
	wait := 5 * time.Millisecond
	deadline := time.Now().Add(decoyAckWait)
	for time.Now().Before(deadline) {
		info := tcpInfo(raw)
		if info == nil {
			return
		}
		last = info
		if info.Bytes_acked-before.Bytes_acked >= uint64(attempt.end) {
			o := classify(before, info)
			if o == outcomeReached {
				logx.Warn("SNI spoof: the %d byte decoy sent with %s reached %s, this connection carried the decoy", n, drop, c.RemoteAddr())
				c.reportReached(attempt, drop.kind)
			} else {
				logx.Debug("SNI spoof: the decoy sent with %s to %s: %s", drop, c.RemoteAddr(), o)
			}
			return
		}
		if info.State == unix.BPF_TCP_CLOSE {
			return
		}
		time.Sleep(wait)
		wait = min(2*wait, 100*time.Millisecond)
	}
}

// verdict tells the TTL cache whether the connection lived after the decoy, starting from
// info, the last TCP_INFO seen. Data from a TTL decoy that reached the server is not a successful
// connection: the TLS client aborts on that answer, so it must not clear the network failure streak.
func (c *decoyConn) verdict(raw syscall.RawConn, before, info *unix.TCPInfo, attempt *decoyAttempt) {
	wait := decoyPoll
	deadline := time.Now().Add(decoyVerdictWait)
	for {
		closed := info == nil || info.State == unix.BPF_TCP_CLOSE || info.State == unix.BPF_TCP_CLOSE_WAIT
		var got uint64
		if info != nil {
			got = info.Bytes_received - before.Bytes_received
		}
		switch {
		// a FIN counts as one byte received, unless we closed first
		case got > 1 || got == 1 && !closed:
			attempt.outcomeMu.Lock()
			if attempt.kind != dropTTL {
				ttls.worked(c.key)
			} else if !attempt.reported.Load() {
				if len(attempt.sid) > 0 && !attempt.sidResolved {
					attempt.verdictWorkedPending = true
				} else if !attempt.sidIndeterminate {
					ttls.worked(c.key)
				}
			}
			attempt.outcomeMu.Unlock()
			return
		case c.localClosed.Load():
			return
		case closed, !time.Now().Before(deadline):
			attempt.outcomeMu.Lock()
			if attempt.reported.Load() {
				attempt.outcomeMu.Unlock()
				// the decoy reached the server: the margin already took it
				return
			}
			logx.Info("SNI spoof: %s sent no data after the decoy, closed: %v", c.RemoteAddr(), closed)
			ttls.failed(c.key, attempt.used)
			attempt.outcomeMu.Unlock()
			return
		}
		time.Sleep(wait)
		// short steps: an fd closed right after the server data reads as a failure
		wait = min(2*wait, 5*time.Millisecond)
		info = tcpInfo(raw)
	}
}

// hopSocketHook sees every probe socket before its connect; tests only.
var hopSocketHook func(fd int)

// probeFD gives a probe socket to the dialer controllers (Android: the VPN's
// protect; a desktop TUN: the physical interface).
type probeFD int

func (p probeFD) Control(f func(fd uintptr)) error { f(uintptr(p)); return nil }

func (p probeFD) Read(func(fd uintptr) bool) error {
	return errors.New("a hop probe is not read")
}

func (p probeFD) Write(func(fd uintptr) bool) error {
	return errors.New("a hop probe is not written")
}

// measureHop returns the server hop: the lowest TTL whose SYN to remote completes, 0 when
// none does, -1 when the real socket is closed already. A server nearer than ttlNearest
// reads as ttlNearest-1: no TTL is used there. Two rounds, about a dozen SYNs: hopCoarse,
// then the TTLs between. The probes copy the mark, the device and the local IP of the real
// socket, so they take its route, and never send data.
func measureHop(ctx context.Context, raw syscall.RawConn, remote *net.TCPAddr, ipv6 bool, controllers []Controller) int {
	var mark int
	var dev string
	var local unix.Sockaddr
	var info *unix.TCPInfo
	var err error
	if cerr := raw.Control(func(fd uintptr) {
		info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if mark, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK); err == nil {
			if dev, err = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE); err == nil {
				local, err = unix.Getsockname(int(fd))
			}
		}
	}); cerr != nil {
		return -1
	} else if err != nil {
		return 0
	}
	family, to := unix.AF_INET, unix.Sockaddr(&unix.SockaddrInet4{Port: remote.Port})
	switch sa := local.(type) {
	case *unix.SockaddrInet4:
		sa.Port = 0
		copy(to.(*unix.SockaddrInet4).Addr[:], remote.IP.To4())
	case *unix.SockaddrInet6:
		sa.Port = 0
		family, to = unix.AF_INET6, &unix.SockaddrInet6{Port: remote.Port}
		copy(to.(*unix.SockaddrInet6).Addr[:], remote.IP.To16())
	default:
		return 0
	}
	network := "tcp4"
	if family == unix.AF_INET6 {
		network = "tcp6"
	}
	level, opt := ttlSockopt(ipv6)
	// a probe that completes does so one round trip after it left: the real connection's
	// handshake just measured that
	wait := hopWait
	if info != nil && info.Rtt > 0 {
		wait = min(hopWait, 2*time.Duration(info.Rtt)*time.Microsecond+100*time.Millisecond)
	}
	// round sends one SYN per entry of ttls and returns the lowest TTL that completed
	round := func(ttls []int) int {
		fds := make([]int, 0, len(ttls))
		defer func() {
			for _, fd := range fds {
				// linger 0: a reset, so no probe stays half open at the server or in TIME_WAIT
				_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1})
				unix.Close(fd)
			}
		}()
		for _, ttl := range ttls {
			fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				return 0
			}
			fds = append(fds, fd)
			for _, ctl := range controllers {
				if err = ctl(network, remote.String(), probeFD(fd)); err != nil {
					return 0
				}
			}
			// a controller may have marked it already
			if got, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK); got != mark {
				if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
					// an unmarked probe could take another route
					logx.Warn("SNI spoof: can't copy the socket mark %d to the hop probes (%s), the hop can't be measured: set a fixed ttl", mark, logx.Err(err))
				}
			}
			if err == nil && dev != "" {
				err = unix.BindToDevice(fd, dev)
			}
			if err == nil {
				err = unix.Bind(fd, local)
			}
			if err == nil {
				err = unix.SetsockoptInt(fd, level, opt, ttl)
			}
			if err == nil && hopSocketHook != nil {
				hopSocketHook(fd)
			}
			if err == nil {
				err = unix.Connect(fd, to)
			}
			if err != nil && err != unix.EINPROGRESS {
				return 0
			}
		}
		return pollHop(fds, ttls, wait)
	}
	hop, below := round(hopCoarse), 0
	if hop == 0 {
		hop, below = round([]int{hopLast}), hopCoarse[len(hopCoarse)-1]
	}
	if hop == 0 {
		return 0
	}
	for _, ttl := range hopCoarse {
		if ttl < hop {
			below = ttl
		}
	}
	// the TTLs between; below ttlNearest only "nearer" matters, so one of them is enough
	var fine []int
	for ttl := max(below+1, ttlNearest-1); ttl < hop; ttl++ {
		for range hopFineTries {
			fine = append(fine, ttl)
		}
	}
	if lower := round(fine); lower > 0 {
		hop = lower
	}
	return hop
}

// pollHop returns the lowest TTL (fds[i] has ttls[i]) whose connect completed within wait, 0
// when none did. All SYNs left together, so after the first completes a lower one is given
// only a short grace.
func pollHop(fds, ttls []int, wait time.Duration) int {
	polls := make([]unix.PollFd, len(fds))
	for i, fd := range fds {
		polls[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLOUT}
	}
	hop := 0
	start := time.Now()
	deadline := start.Add(wait)
	for {
		pending := false
		for i, p := range polls {
			pending = pending || p.Fd >= 0 && (hop == 0 || ttls[i] < hop)
		}
		left := time.Until(deadline)
		if left <= 0 || !pending {
			return hop
		}
		if _, err := unix.Poll(polls, int(left.Milliseconds())+1); err != nil && err != unix.EINTR {
			return hop
		}
		for i := range polls {
			p := &polls[i]
			if p.Fd < 0 || p.Revents == 0 {
				continue
			}
			if e, err := unix.GetsockoptInt(int(p.Fd), unix.SOL_SOCKET, unix.SO_ERROR); err == nil && e == 0 && (hop == 0 || ttls[i] < hop) {
				if grace := max(hopGrace, time.Since(start)/4); hop == 0 && time.Until(deadline) > grace {
					deadline = time.Now().Add(grace)
				}
				hop = ttls[i]
			}
			p.Fd = -1
		}
	}
}

func tcpInfo(raw syscall.RawConn) *unix.TCPInfo {
	var info *unix.TCPInfo
	_ = raw.Control(func(fd uintptr) { info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
	return info
}
