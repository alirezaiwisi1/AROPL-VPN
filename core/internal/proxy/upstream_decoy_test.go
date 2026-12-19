package proxy

import (
	"bytes"
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/tlsdecoy"
)

// TestTheDecoyIsOnTheUpstreamDialPath: handshakeAt, the one place every
// connection to Mozilla completes TLS, sends the fake name first when SNI
// spoofing is on.
func TestTheDecoyIsOnTheUpstreamDialPath(t *testing.T) {
	previous := tlsdecoy.Current()
	t.Cleanup(func() { tlsdecoy.Set(previous) })
	tlsdecoy.Set(tlsdecoy.Config{Mode: tlsdecoy.ModeOn, Names: []string{"chatgpt.com"}, Drop: "255"})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var got []byte
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				mu.Lock()
				got = append(got, buf[:n]...)
				mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The server here speaks no TLS, so the handshake fails: what this test
	// reads is what went out.
	if _, _, err := handshakeAt(ctx, "example.com", ln.Addr().String(), "example.com", firefoxHandshakeFor(alpnH2)); err == nil {
		t.Fatal("a server that is no TLS server completed a handshake")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		data := append([]byte(nil), got...)
		mu.Unlock()
		if len(data) > 0 {
			if !bytes.Contains(data, []byte("chatgpt.com")) {
				t.Fatalf("the ClientHello names no fake name: %q", data[:min(len(data), 120)])
			}
			if bytes.Contains(data, []byte("example.com")) {
				t.Fatal("the ClientHello still carries the real name")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("nothing reached the server")
}

// TestNoDecoyWithoutTheSetting: with the layer off, the real name goes out.
func TestNoDecoyWithoutTheSetting(t *testing.T) {
	previous := tlsdecoy.Current()
	t.Cleanup(func() { tlsdecoy.Set(previous) })
	tlsdecoy.Set(tlsdecoy.Config{Mode: tlsdecoy.ModeOff})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := conn.Read(buf)
		got <- append([]byte(nil), buf[:n]...)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, _ = handshakeAt(ctx, "example.com", ln.Addr().String(), "example.com", firefoxHandshakeFor(alpnH2))
	select {
	case data := <-got:
		if !bytes.Contains(data, []byte("example.com")) {
			t.Fatal("the ClientHello does not carry the real name")
		}
		if bytes.Contains(data, []byte("chatgpt.com")) {
			t.Fatal("a decoy went out with the layer off")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nothing reached the server")
	}
}
