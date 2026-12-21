package proxy

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/tlsdecoy"
)

// handshakeAt, where every TCP connection to Mozilla starts TLS, sends the
// fake name first with SNI spoofing on, and the real name alone with it off.
// TTL 255 lets the decoy reach this test's server, so it is what arrives.
func TestHandshakeSendsTheDecoyWhenOn(t *testing.T) {
	t.Cleanup(func() { tlsdecoy.Set(tlsdecoy.Config{}) })
	for _, on := range []bool{false, true} {
		if on && !tlsdecoy.Available() {
			t.Skip("no decoy on this platform")
		}
		tlsdecoy.Set(tlsdecoy.Config{On: on, Name: "chatgpt.com", TTL: 255})
		data := firstBytes(t)
		if got := bytes.Contains(data, []byte("chatgpt.com")); got != on {
			t.Errorf("on=%t: fake name sent=%t", on, got)
		}
		if got := bytes.Contains(data, []byte("example.com")); got == on {
			t.Errorf("on=%t: real name first=%t", on, got)
		}
	}
}

// firstBytes is what a server got of a handshakeAt for example.com before
// the handshake failed (it speaks no TLS).
func firstBytes(t *testing.T) []byte {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			got <- nil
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
	if _, _, err := handshakeAt(ctx, "example.com", ln.Addr().String(), "example.com", firefoxHandshakeFor(alpnH2)); err == nil {
		t.Fatal("a server that speaks no TLS completed a handshake")
	}
	return <-got
}
