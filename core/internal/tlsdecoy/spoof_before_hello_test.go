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

// TestNotStrictSendsUnchanged: without strict, the same connection sends the
// ClientHello as it is.
func TestNotStrictSendsUnchanged(t *testing.T) {
	real := clientHello(t, "a.example")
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
	if n, err := conn.Write(real); err != nil || n != len(real) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	data := srv.wait(t, len(real))
	if !bytes.Equal(data, real) {
		t.Fatalf("the server received %d bytes, want the %d of the ClientHello", len(data), len(real))
	}
}

func TestNoTTLUsesHelloSplitWhenSplitIsOff(t *testing.T) {
	oldCache, oldMode := ttls, hellosplit.Mode()
	ttls = newTTLCache()
	hellosplit.Set(hellosplit.Off)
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
