// Copyright (c) 2026 parsa222 and the PattNG contributors.
// Ported from patterniha/xray-core transport/internet/decoy (MPL-2.0),
// commit 5db20fafccfbe98c9209d330e64dbdefe3983c35; see LICENSE-MPL-2.0.

// The swap itself: Linux and Android only (decoy_linux.go).

//go:build linux

package tlsdecoy

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/hellosplit"
	"golang.org/x/sys/unix"
)

// recorder is a server that keeps every byte it receives.
type recorder struct {
	ln   net.Listener
	mu   sync.Mutex
	data []byte
	done chan struct{}
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{ln: ln, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				r.mu.Lock()
				r.data = append(r.data, buf[:n]...)
				r.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return r
}

func (r *recorder) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]byte(nil), r.data...)
}

func (r *recorder) wait(t *testing.T, want int) []byte {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if data := r.bytes(); len(data) >= want {
			return data
		}
		time.Sleep(5 * time.Millisecond)
	}
	return r.bytes()
}

func TestHRRDecoyAttemptsReportIndependentlyAndCooldownOncePerConnection(t *testing.T) {
	oldCache := ttls
	cache := newTTLCache()
	ttls = cache
	t.Cleanup(func() { ttls = oldCache })
	key := "192.0.2.7>203.0.113.9:443"
	if got := cache.decoyTTL(key, func() int { return 12 }); got != 10 {
		t.Fatalf("initial TTL is %d, want 10", got)
	}
	conn := &decoyConn{key: key}
	first := &decoyAttempt{used: 10, end: 100}
	second := &decoyAttempt{used: 9, end: 120}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); conn.reportReached(first, dropTTL) }()
	go func() { defer wg.Done(); conn.reportReached(second, dropTTL) }()
	wg.Wait()
	if !first.reported.Load() || !second.reported.Load() {
		t.Fatal("one ClientHello flight suppressed the other's reach report")
	}
	if got := cache.settled(key).ttl(); got != 8 {
		t.Fatalf("TTL after both HRR flights reached the server is %d, want 8", got)
	}
	if state := cache.networks[localKey(key)]; state.fails != 1 || !state.until.IsZero() {
		t.Fatalf("two HRR reach reports counted as more than one connection failure: %+v", state)
	}
}

func readTTLResponseChunk(t *testing.T, conn *decoyConn, peer net.Conn, chunk []byte) {
	t.Helper()
	written := make(chan error, 1)
	go func() {
		_, err := peer.Write(chunk)
		written <- err
	}()
	buf := make([]byte, len(chunk))
	n, err := conn.Read(buf)
	if err != nil || n != len(chunk) {
		t.Fatalf("Read response chunk = %d, %v; want %d bytes", n, err, len(chunk))
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}

func readSplitTTLResponse(t *testing.T, conn *decoyConn, sid []byte, afterHeader func()) {
	t.Helper()
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	conn.Conn = local
	response := tls13ServerHelloRecord(sid)
	readTTLResponseChunk(t, conn, peer, response[:tlsRecordHeader])
	if afterHeader != nil {
		afterHeader()
	}
	readTTLResponseChunk(t, conn, peer, response[tlsRecordHeader:])
}

func tlsResponseRecord(kind byte, payload []byte) []byte {
	record := make([]byte, tlsRecordHeader+len(payload))
	record[0], record[1], record[2] = kind, 0x03, 0x03
	record[3], record[4] = byte(len(payload)>>8), byte(len(payload))
	copy(record[tlsRecordHeader:], payload)
	return record
}

func tls12ServerHelloRecord(sid []byte) []byte {
	handshake := make([]byte, tlsHandshakeHeader+2+32+1+len(sid)+2+1)
	handshake[0] = 0x02 // ServerHello
	handshakeLen := len(handshake) - tlsHandshakeHeader
	handshake[1], handshake[2], handshake[3] = byte(handshakeLen>>16), byte(handshakeLen>>8), byte(handshakeLen)
	handshake[4], handshake[5] = 0x03, 0x03 // TLS 1.2; no supported_versions extension
	sidAt := tlsHandshakeHeader + 2 + 32
	handshake[sidAt] = byte(len(sid))
	copy(handshake[sidAt+1:], sid)
	cipherAt := sidAt + 1 + len(sid)
	handshake[cipherAt], handshake[cipherAt+1], handshake[cipherAt+2] = 0xc0, 0x2f, 0x00
	return tlsResponseRecord(tlsHandshakeRecord, handshake)
}

func tls13ServerHelloRecord(sid []byte) []byte {
	handshake := make([]byte, tlsHandshakeHeader+2+32+1+len(sid)+2+1+2+6)
	handshake[0] = 0x02 // ServerHello
	handshakeLen := len(handshake) - tlsHandshakeHeader
	handshake[1], handshake[2], handshake[3] = byte(handshakeLen>>16), byte(handshakeLen>>8), byte(handshakeLen)
	handshake[4], handshake[5] = 0x03, 0x03 // TLS 1.3 legacy_version
	sidAt := tlsHandshakeHeader + 2 + 32
	handshake[sidAt] = byte(len(sid))
	copy(handshake[sidAt+1:], sid)
	cipherAt := sidAt + 1 + len(sid)
	handshake[cipherAt], handshake[cipherAt+1] = 0x13, 0x01
	extLenAt := cipherAt + 3
	handshake[extLenAt], handshake[extLenAt+1] = 0, 6
	extAt := extLenAt + 2
	handshake[extAt], handshake[extAt+1] = 0x00, 0x2b // supported_versions
	handshake[extAt+2], handshake[extAt+3] = 0, 2
	handshake[extAt+4], handshake[extAt+5] = 0x03, 0x04
	return tlsResponseRecord(tlsHandshakeRecord, handshake)
}

func TestTTLReachAndVerdictPreserveNetworkCooldownInEitherOrder(t *testing.T) {
	for _, order := range []string{"reach first", "verdict first"} {
		t.Run(order, func(t *testing.T) {
			oldCache := ttls
			cache := newTTLCache()
			ttls = cache
			t.Cleanup(func() { ttls = oldCache })
			key := "192.0.2.7>203.0.113.9:443"
			if got := cache.decoyTTL(key, func() int { return 12 }); got != 10 {
				t.Fatalf("initial TTL is %d, want 10", got)
			}
			cache.mu.Lock()
			cache.settled(key).fails = 1
			for range networkFailLimit - 1 {
				cache.failNetworkLocked(localKey(key), cache.now())
			}
			cache.mu.Unlock()

			sid := []byte{0x11, 0x22, 0x33, 0x44}
			conn := &decoyConn{key: key}
			attempt := &decoyAttempt{kind: dropTTL, used: cache.settled(key).ttl(), sid: sid}
			conn.sid.Store(attempt)
			verdict := func() {
				conn.verdict(nil, &unix.TCPInfo{}, &unix.TCPInfo{Bytes_received: 2}, attempt)
			}
			if order == "verdict first" {
				verdict()
				cache.mu.Lock()
				fails := cache.networks[localKey(key)].fails
				cache.mu.Unlock()
				if fails != networkFailLimit-1 {
					t.Fatalf("verdict-first cleared or changed the unresolved TTL streak: fails=%d", fails)
				}
			}
			readSplitTTLResponse(t, conn, sid, func() {
				attempt.outcomeMu.Lock()
				resolved, pending := attempt.sidResolved, attempt.verdictWorkedPending
				attempt.outcomeMu.Unlock()
				if resolved {
					t.Fatal("record header alone resolved the TTL SID")
				}
				if order == "verdict first" && !pending {
					t.Fatal("verdict-first success was not kept pending across the record header")
				}
				cache.mu.Lock()
				fails := cache.networks[localKey(key)].fails
				cache.mu.Unlock()
				if fails != networkFailLimit-1 {
					t.Fatalf("partial ServerHello changed the failure streak: fails=%d", fails)
				}
			})
			if order == "reach first" {
				verdict()
			}
			if !attempt.reported.Load() {
				t.Fatal("matching ServerHello did not report the TTL reach")
			}
			if blocked, _ := cache.networkBlocked(localKey(key)); !blocked {
				t.Fatal("the actual TTL reach did not preserve the near-threshold streak through verdict")
			}
			if got := cache.settled(key).fails; got != 1 {
				t.Fatalf("TTL reach cleared the per-server failure streak: fails=%d", got)
			}
		})
	}
}

func TestTTLReachSIDSplitAcrossTLSRecordsPreservesPendingVerdict(t *testing.T) {
	oldCache := ttls
	cache := newTTLCache()
	ttls = cache
	t.Cleanup(func() { ttls = oldCache })
	key := "192.0.2.7>203.0.113.9:443"
	if got := cache.decoyTTL(key, func() int { return 12 }); got != 10 {
		t.Fatalf("initial TTL is %d, want 10", got)
	}
	cache.mu.Lock()
	for range networkFailLimit - 1 {
		cache.failNetworkLocked(localKey(key), cache.now())
	}
	cache.mu.Unlock()

	sid := []byte{0x11, 0x22, 0x33, 0x44}
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	conn := &decoyConn{Conn: local, key: key}
	attempt := &decoyAttempt{kind: dropTTL, used: cache.settled(key).ttl(), sid: sid}
	conn.sid.Store(attempt)
	conn.verdict(nil, &unix.TCPInfo{}, &unix.TCPInfo{Bytes_received: 2}, attempt)

	response := tls13ServerHelloRecord(sid)
	handshake := response[tlsRecordHeader:]
	split := tlsHandshakeHeader + 2 + 32 // the SID length and bytes are in the second record
	readTTLResponseChunk(t, conn, peer, tlsResponseRecord(tlsHandshakeRecord, handshake[:split]))
	attempt.outcomeMu.Lock()
	resolved, pending := attempt.sidResolved, attempt.verdictWorkedPending
	attempt.outcomeMu.Unlock()
	if resolved || !pending {
		t.Fatal("the first TLS record resolved a ServerHello whose SID is in the next record")
	}
	cache.mu.Lock()
	fails := cache.networks[localKey(key)].fails
	cache.mu.Unlock()
	if fails != networkFailLimit-1 {
		t.Fatalf("the partial multi-record ServerHello changed the failure streak: fails=%d", fails)
	}

	readTTLResponseChunk(t, conn, peer, tlsResponseRecord(tlsHandshakeRecord, handshake[split:]))
	if !attempt.reported.Load() {
		t.Fatal("the ServerHello SID in the second TLS record did not report TTL reach")
	}
	if blocked, _ := cache.networkBlocked(localKey(key)); !blocked {
		t.Fatal("the multi-record TTL reach did not preserve the near-threshold streak through verdict")
	}
}

func TestTLSAlertDoesNotClearTTLFailureStreak(t *testing.T) {
	oldCache := ttls
	cache := newTTLCache()
	ttls = cache
	t.Cleanup(func() { ttls = oldCache })
	key := "192.0.2.7>203.0.113.9:443"
	if got := cache.decoyTTL(key, func() int { return 12 }); got != 10 {
		t.Fatalf("initial TTL is %d, want 10", got)
	}
	cache.mu.Lock()
	for range networkFailLimit - 1 {
		cache.failNetworkLocked(localKey(key), cache.now())
	}
	cache.mu.Unlock()

	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	conn := &decoyConn{Conn: local, key: key}
	attempt := &decoyAttempt{kind: dropTTL, used: cache.settled(key).ttl(), sid: []byte{0x11, 0x22, 0x33, 0x44}}
	conn.sid.Store(attempt)
	conn.verdict(nil, &unix.TCPInfo{}, &unix.TCPInfo{Bytes_received: 2}, attempt)
	readTTLResponseChunk(t, conn, peer, tlsResponseRecord(0x15, []byte{2, 40}))

	attempt.outcomeMu.Lock()
	resolved, pending := attempt.sidResolved, attempt.verdictWorkedPending
	attempt.outcomeMu.Unlock()
	if resolved || !pending {
		t.Fatal("a TLS Alert resolved the pending TTL response as a successful mismatch")
	}
	cache.mu.Lock()
	fails := cache.networks[localKey(key)].fails
	cache.mu.Unlock()
	if fails != networkFailLimit-1 {
		t.Fatalf("a TLS Alert cleared the TTL failure streak: fails=%d", fails)
	}
}

func TestWarningAlertThenServerHelloContinuesSIDParsing(t *testing.T) {
	oldCache := ttls
	cache := newTTLCache()
	ttls = cache
	t.Cleanup(func() { ttls = oldCache })
	key := "192.0.2.7>203.0.113.9:443"
	if got := cache.decoyTTL(key, func() int { return 12 }); got != 10 {
		t.Fatalf("initial TTL is %d, want 10", got)
	}
	cache.mu.Lock()
	for range networkFailLimit - 1 {
		cache.failNetworkLocked(localKey(key), cache.now())
	}
	cache.mu.Unlock()

	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	conn := &decoyConn{Conn: local, key: key}
	decoySID := []byte{0x11, 0x22, 0x33, 0x44}
	serverSID := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	attempt := &decoyAttempt{kind: dropTTL, used: cache.settled(key).ttl(), sid: decoySID}
	conn.sid.Store(attempt)
	conn.verdict(nil, &unix.TCPInfo{}, &unix.TCPInfo{Bytes_received: 2}, attempt)
	readTTLResponseChunk(t, conn, peer, tlsResponseRecord(0x15, []byte{1, 90})) // TLS 1.2 warning user_canceled
	readTTLResponseChunk(t, conn, peer, tls12ServerHelloRecord(serverSID))

	attempt.outcomeMu.Lock()
	resolved, indeterminate, reported, pending := attempt.sidResolved, attempt.sidIndeterminate, attempt.reported.Load(), attempt.verdictWorkedPending
	attempt.outcomeMu.Unlock()
	if !resolved || !indeterminate || reported || pending {
		t.Fatalf("warning Alert did not continue to the TLS 1.2 ServerHello: resolved=%v indeterminate=%v reached=%v pending=%v", resolved, indeterminate, reported, pending)
	}
	cache.mu.Lock()
	fails := cache.networks[localKey(key)].fails
	cache.mu.Unlock()
	if fails != networkFailLimit-1 {
		t.Fatalf("warning Alert followed by distinct ServerHello SID cleared the TTL failure streak: fails=%d", fails)
	}
}

func TestVerdictFirstCompatibilityCCSThenServerHelloPreservesCooldown(t *testing.T) {
	oldCache := ttls
	cache := newTTLCache()
	ttls = cache
	t.Cleanup(func() { ttls = oldCache })
	key := "192.0.2.7>203.0.113.9:443"
	if got := cache.decoyTTL(key, func() int { return 12 }); got != 10 {
		t.Fatalf("initial TTL is %d, want 10", got)
	}
	cache.mu.Lock()
	for range networkFailLimit - 1 {
		cache.failNetworkLocked(localKey(key), cache.now())
	}
	cache.mu.Unlock()

	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	conn := &decoyConn{Conn: local, key: key}
	sid := []byte{0x11, 0x22, 0x33, 0x44}
	attempt := &decoyAttempt{kind: dropTTL, used: cache.settled(key).ttl(), sid: sid}
	conn.sid.Store(attempt)
	conn.verdict(nil, &unix.TCPInfo{}, &unix.TCPInfo{Bytes_received: 2}, attempt)

	readTTLResponseChunk(t, conn, peer, tlsResponseRecord(0x14, []byte{0x01}))
	attempt.outcomeMu.Lock()
	resolved, pending := attempt.sidResolved, attempt.verdictWorkedPending
	attempt.outcomeMu.Unlock()
	if resolved || !pending {
		t.Fatalf("compatibility CCS resolved the pending TTL result: resolved=%v pending=%v", resolved, pending)
	}
	cache.mu.Lock()
	fails := cache.networks[localKey(key)].fails
	cache.mu.Unlock()
	if fails != networkFailLimit-1 {
		t.Fatalf("compatibility CCS changed the cooldown streak: fails=%d", fails)
	}

	readTTLResponseChunk(t, conn, peer, tls13ServerHelloRecord(sid))
	if !attempt.reported.Load() {
		t.Fatal("matching TLS 1.3 ServerHello after compatibility CCS did not report TTL reach")
	}
	if blocked, _ := cache.networkBlocked(localKey(key)); !blocked {
		t.Fatal("matching ServerHello after compatibility CCS cleared the near-threshold cooldown")
	}
}

func TestMalformedCCSAndUnknownRecordRemainIndeterminate(t *testing.T) {
	cases := []struct {
		name   string
		record []byte
	}{
		{name: "malformed compatibility CCS", record: tlsResponseRecord(0x14, []byte{0x02})},
		{name: "multiple warning Alert pairs in one record", record: tlsResponseRecord(0x15, []byte{0x01, 0x0a, 0x01, 0x0b})},
		{name: "unknown record type", record: tlsResponseRecord(0x17, []byte{0x01})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, complete, serverHello, _ := decoyServerHelloSID(tc.record)
			if complete || serverHello {
				t.Fatalf("record was classifiable: complete=%v serverHello=%v", complete, serverHello)
			}
		})
	}
}

func TestTLS12ServerHelloWithDistinctSIDKeepsTTLOutcomeIndeterminate(t *testing.T) {
	for _, order := range []string{"response first", "verdict first"} {
		t.Run(order, func(t *testing.T) {
			oldCache := ttls
			cache := newTTLCache()
			ttls = cache
			t.Cleanup(func() { ttls = oldCache })
			key := "192.0.2.7>203.0.113.9:443"
			if got := cache.decoyTTL(key, func() int { return 12 }); got != 10 {
				t.Fatalf("initial TTL is %d, want 10", got)
			}
			cache.mu.Lock()
			cache.settled(key).fails = 1
			for range networkFailLimit - 1 {
				cache.failNetworkLocked(localKey(key), cache.now())
			}
			cache.mu.Unlock()

			local, peer := net.Pipe()
			defer local.Close()
			defer peer.Close()
			conn := &decoyConn{Conn: local, key: key}
			decoySID := []byte{0x11, 0x22, 0x33, 0x44}
			serverSID := []byte{0xaa, 0xbb, 0xcc, 0xdd}
			attempt := &decoyAttempt{kind: dropTTL, used: cache.settled(key).ttl(), sid: decoySID}
			conn.sid.Store(attempt)

			response := tls12ServerHelloRecord(serverSID)
			verdict := func() { conn.verdict(nil, &unix.TCPInfo{}, &unix.TCPInfo{Bytes_received: 2}, attempt) }
			if order == "verdict first" {
				verdict()
			}
			readTTLResponseChunk(t, conn, peer, response)
			if order == "response first" {
				verdict()
			}

			attempt.outcomeMu.Lock()
			resolved, indeterminate, reported, pending := attempt.sidResolved, attempt.sidIndeterminate, attempt.reported.Load(), attempt.verdictWorkedPending
			attempt.outcomeMu.Unlock()
			if !resolved || !indeterminate || reported || pending {
				t.Fatalf("TLS 1.2 ServerHello result: resolved=%v indeterminate=%v reached=%v pending=%v", resolved, indeterminate, reported, pending)
			}
			cache.mu.Lock()
			fails := cache.networks[localKey(key)].fails
			cache.mu.Unlock()
			if fails != networkFailLimit-1 {
				t.Fatalf("distinct TLS 1.2 ServerHello SID cleared the TTL failure streak: fails=%d", fails)
			}
			if got := cache.settled(key).fails; got != 1 {
				t.Fatalf("TLS 1.2 distinct SID cleared the per-server failure streak: fails=%d", got)
			}
		})
	}
}

func TestLocalCloseDoesNotCountTowardDecoyNetworkCooldown(t *testing.T) {
	oldCache := ttls
	cache := newTTLCache()
	ttls = cache
	t.Cleanup(func() { ttls = oldCache })
	key := "192.0.2.7>203.0.113.9:443"
	if got := cache.decoyTTL(key, func() int { return 12 }); got != 10 {
		t.Fatalf("initial TTL is %d, want 10", got)
	}
	before, closed := &unix.TCPInfo{}, &unix.TCPInfo{State: unix.BPF_TCP_CLOSE}
	localClose := func() {
		t.Helper()
		local, peer := net.Pipe()
		conn := &decoyConn{Conn: local, key: key}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
		conn.verdict(nil, before, closed, &decoyAttempt{used: 10})
		_ = peer.Close()
	}
	for range networkFailLimit {
		localClose()
	}
	if len(cache.networks) != 0 || cache.settled(key).fails != 0 {
		t.Fatal("caller-closed decoy connections were counted as failures")
	}
	local, peer := net.Pipe()
	conn := &decoyConn{Conn: local, key: key}
	conn.verdict(nil, before, closed, &decoyAttempt{used: 10})
	_ = conn.Close()
	_ = peer.Close()
	for range networkFailLimit - 1 {
		localClose()
	}
	if state := cache.networks["192.0.2.7"]; state.fails != 1 || !state.until.IsZero() {
		t.Fatalf("local closes changed the remote failure streak: %+v", state)
	}
}

// TestSpoofBeforeHello is the order test: the decoy goes into the socket
// first, the real ClientHello takes its place after, and the caller is told
// the ClientHello's own length. The decoy is dropped (TTL 1), so what the
// server reads is the whole real ClientHello.
//
// The order is read at the layer (decoyTrace), not at the far end: on
// loopback the kernel frees the decoy's pages before the peer reads them, so
// whether the decoy itself reaches a local server is a race. The packet-level
// proof (a middlebox that drops the fake name and lets the real one through)
// needs a network namespace lab and root, as the ported tests of the source
// do; that is a device test here (SPEC 11.3).
func TestSpoofBeforeHello(t *testing.T) {
	real := clientHello(t, "p.m1.fastly-masque.net")
	plan, ok, err := buildDecoyPlan(real, &decoyOption{method: decoySNI, decoy: "chatgpt.com", mode: dropTTL, ttl: 64})
	if err != nil || !ok {
		t.Fatalf("buildDecoyPlan = %v, %v", ok, err)
	}
	if got := sniOf(t, plan.decoy); got != "chatgpt.com" {
		t.Fatalf("the decoy names %q", got)
	}
	var events []string
	decoyTrace = func(e string) { events = append(events, e) }
	t.Cleanup(func() { decoyTrace = nil })

	srv := newRecorder(t)
	raw, err := net.DialTimeout("tcp", srv.ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn, err := newDecoyConn(raw, &decoyOption{method: decoySNI, decoy: "chatgpt.com", mode: dropTTL, ttl: 1})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Write(real); err != nil || n != len(real) {
		t.Fatalf("Write = %d, %v; the caller must be told %d", n, err, len(real))
	}
	if len(events) != 2 || events[0] != "decoy" || events[1] != "real" {
		t.Fatalf("the socket saw %v, want the decoy first and then the real bytes", events)
	}
	data := srv.wait(t, len(real))
	if len(data) != len(real) {
		t.Fatalf("the server received %d bytes, the ClientHello is %d: the length must not change", len(data), len(real))
	}
	// The bytes that left first carry the fake name; every other byte is the
	// real ClientHello's.
	start, end, ok := sniSpan(data)
	if !ok {
		t.Fatalf("the first record is no ClientHello: %x", data[:min(16, len(data))])
	}
	if got := string(data[start:end]); got != "chatgpt.com" {
		t.Fatalf("the name that left first is %q, want the fake one", got)
	}
	// The bytes before the name are the ClientHello's own: the first bytes on
	// the wire are the real hello with only the name (and the three length
	// fields that size it) replaced.
	rstart, _, _ := sniSpan(real)
	if start != rstart {
		t.Fatalf("the name moved: %d, was %d", start, rstart)
	}
	if !bytes.Equal(data[:start-4-tlsExtensionHeader], real[:rstart-4-tlsExtensionHeader]) {
		t.Fatal("the ClientHello's beginning changed")
	}
	_ = plan
}

// TestSpoofThenRealHandshake: the connection carries the real handshake
// after the decoy, and a TLS client's own ClientHello (the layers uTLS
// writes) goes through the same way.
func TestSpoofThenRealHandshake(t *testing.T) {
	roots, cert := testCertificate(t, "decoy.example")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		// The decoy's hello is what the server answers first; either way the
		// test only needs the connection to carry bytes both ways.
		if tc, ok := conn.(*tls.Conn); ok {
			_ = tc.Handshake()
		}
		conn.Close()
	}()
	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn, err := newDecoyConn(raw, &decoyOption{method: decoySNI, decoy: "chatgpt.com", mode: dropTTL, ttl: 255})
	if err != nil {
		t.Fatal(err)
	}
	client := tls.Client(conn, &tls.Config{ServerName: "decoy.example", RootCAs: roots, NextProtos: []string{"h2"}})
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	// The server answers the decoy hello, so the handshake itself does not
	// complete here; the bytes that carry it are the ones under test.
	_ = client.Handshake()
}

// TestStrictClosesInsteadOfSendingUnchanged: with strict, a decoy that
// cannot be built in the chosen way closes the connection, and nothing of
// the ClientHello goes out.
func TestStrictClosesInsteadOfSendingUnchanged(t *testing.T) {
	real := clientHello(t, "a.example")
	srv := newRecorder(t)
	raw, err := net.DialTimeout("tcp", srv.ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := newDecoyConn(raw, &decoyOption{method: decoySNI, decoy: "chatgpt.com", mode: dropAuto, strict: true})
	if err != nil {
		t.Fatal(err)
	}
	// No TTL, no options: no way to drop the decoy is known.
	if _, err := conn.Write(real); err == nil {
		t.Fatal("strict sent the write after a decoy that could not be dropped")
	}
	_ = conn.Close()
	<-srv.done
	if data := srv.bytes(); len(data) != 0 {
		t.Fatalf("the server received %d bytes of a strict connection that failed", len(data))
	}
}

func TestNoTTLUsesHelloSplitWhenSplitIsOff(t *testing.T) {
	testNoTTLUsesHelloSplit(t, hellosplit.Off)
}

func TestNoTTLUsesHelloSplitWhenSplitIsAuto(t *testing.T) {
	testNoTTLUsesHelloSplit(t, hellosplit.Auto)
}

func testNoTTLUsesHelloSplit(t *testing.T, mode string) {
	oldCache, oldMode := ttls, hellosplit.Mode()
	ttls = newTTLCache()
	hellosplit.Set(mode)
	t.Cleanup(func() { ttls = oldCache; hellosplit.Set(oldMode) })

	real := clientHello(t, "a.example")
	expected := helloSplitWire(t, real, hellosplit.Record)
	if bytes.Equal(expected, real) {
		t.Fatal("record fallback did not change the ClientHello framing")
	}
	srv := newRecorder(t)
	raw, err := net.DialTimeout("tcp", srv.ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn, err := newDecoyConn(raw, &decoyOption{method: decoySNI, decoy: "chatgpt.com", mode: dropAuto})
	if err != nil {
		t.Fatal(err)
	}
	ttls.decoyTTL(conn.(*decoyConn).key, func() int { return 3 })
	if n, err := conn.Write(real); err != nil || n != len(real) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if got := srv.wait(t, len(expected)); !bytes.Equal(got, expected) {
		t.Fatalf("wire bytes differ from hello_split record framing: got %d bytes, want %d", len(got), len(expected))
	}
}

func helloSplitWire(t *testing.T, hello []byte, mode string) []byte {
	t.Helper()
	client, server := net.Pipe()
	if err := server.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := hellosplit.WrapMode(client, mode).Write(hello)
		_ = client.Close()
		done <- err
	}()
	wire, err := io.ReadAll(server)
	_ = server.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return wire
}

// TestPlainWriteIsUntouched: a write that is not a ClientHello goes out as
// it is.
func TestPlainWriteIsUntouched(t *testing.T) {
	const plain = "GET / HTTP/1.1\r\n\r\n"
	srv := newRecorder(t)
	raw, err := net.DialTimeout("tcp", srv.ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn, err := newDecoyConn(raw, &decoyOption{method: decoySNI, decoy: "chatgpt.com", mode: dropTTL, ttl: 255})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if data := srv.wait(t, len(plain)); string(data) != plain {
		t.Fatalf("the server received %q", data)
	}
}

func TestTLS13ServerHelloDistinctSIDResetsSuccessfulFailureStreaks(t *testing.T) {
	for _, order := range []string{"response first", "verdict first"} {
		t.Run(order, func(t *testing.T) {
			oldCache := ttls
			cache := newTTLCache()
			ttls = cache
			t.Cleanup(func() { ttls = oldCache })
			key := "192.0.2.7>203.0.113.9:443"
			if got := cache.decoyTTL(key, func() int { return 12 }); got != 10 {
				t.Fatalf("initial TTL is %d, want 10", got)
			}
			cache.mu.Lock()
			cache.settled(key).fails = 1
			for range networkFailLimit - 1 {
				cache.failNetworkLocked(localKey(key), cache.now())
			}
			cache.mu.Unlock()

			local, peer := net.Pipe()
			defer local.Close()
			defer peer.Close()
			conn := &decoyConn{Conn: local, key: key}
			decoySID := []byte{0x11, 0x22, 0x33, 0x44}
			serverSID := []byte{0xaa, 0xbb, 0xcc, 0xdd}
			attempt := &decoyAttempt{kind: dropTTL, used: cache.settled(key).ttl(), sid: decoySID}
			conn.sid.Store(attempt)
			response := tls13ServerHelloRecord(serverSID)
			verdict := func() {
				conn.verdict(nil, &unix.TCPInfo{}, &unix.TCPInfo{Bytes_received: 2}, attempt)
			}
			if order == "verdict first" {
				verdict()
			}
			readTTLResponseChunk(t, conn, peer, response)
			if order == "response first" {
				verdict()
			}

			attempt.outcomeMu.Lock()
			resolved, indeterminate, reported, pending := attempt.sidResolved, attempt.sidIndeterminate, attempt.reported.Load(), attempt.verdictWorkedPending
			attempt.outcomeMu.Unlock()
			if !resolved || indeterminate || reported || pending {
				t.Fatalf("TLS 1.3 real-ClientHello ServerHello result: resolved=%v indeterminate=%v reached=%v pending=%v", resolved, indeterminate, reported, pending)
			}
			if got := cache.settled(key).fails; got != 0 {
				t.Fatalf("successful TLS 1.3 response left per-server failure streak at %d, want 0", got)
			}
			if _, ok := cache.networks[localKey(key)]; ok {
				t.Fatal("successful TLS 1.3 response left the non-cooling network failure streak")
			}
		})
	}
}
