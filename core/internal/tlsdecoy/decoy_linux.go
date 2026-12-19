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
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/armanlife/arman-vpn-client/core/internal/logx"
)

// decoyQueueWait bounds how long the decoy may wait in the socket's queue
// before the swap gives up and the connection is closed.
const (
	decoyQueueWait = time.Second
	decoyPoll      = time.Millisecond
	decoySettle    = 5 * time.Millisecond
	// a lost SYN inflates the handshake's round trip to over a second: don't wait that long
	decoySettleMost = 500 * time.Millisecond
)

var ipOptionNops = []byte{1, 1, 1, 1}

// decoyConn is a TCP connection whose first write goes out with a decoy
// ClientHello in front, which dies before the server; the kernel's
// retransmission then carries the real bytes.
type decoyConn struct {
	net.Conn
	opt  *decoyOption
	ipv6 bool
	// phase: 0 before the first write, 1 until the write after it, then 2
	phase atomic.Int32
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
	return &decoyConn{Conn: conn, opt: opt, ipv6: isIPv6(conn.RemoteAddr())}, nil
}

func isIPv6(addr net.Addr) bool {
	a, ok := addr.(*net.TCPAddr)
	return ok && a.IP.To4() == nil
}

func (c *decoyConn) RawConn() net.Conn { return c.Conn }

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
		return c.unchanged(p, "no way to drop the decoy is known")
	}
	sent := 0
	if len(plan.pre) > 0 {
		n, err := c.Conn.Write(plan.pre)
		sent += n
		if err != nil {
			return sent, err
		}
	}
	if err := decoySend(raw, addr, plan.real, plan.decoy, drop, c.ipv6); err != nil {
		logx.Warn("SNI spoof: connection to %s closed: %s", c.RemoteAddr(), logx.Err(err))
		c.Conn.Close()
		return sent, err
	}
	sent += len(plan.real)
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

func (c *decoyConn) pickDrop() decoyDrop {
	switch c.opt.mode {
	case dropTTL:
		return decoyDrop{kind: dropTTL, ttl: c.opt.ttl}
	case dropOptions:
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

func tcpInfo(raw syscall.RawConn) *unix.TCPInfo {
	var info *unix.TCPInfo
	_ = raw.Control(func(fd uintptr) { info, _ = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO) })
	return info
}
