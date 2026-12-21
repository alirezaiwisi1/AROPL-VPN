// Copyright (c) 2026 parsa222 and the PattNG contributors.
// Ported from patterniha/xray-core transport/internet/decoy (MPL-2.0),
// commit 5db20fafccfbe98c9209d330e64dbdefe3983c35; see LICENSE-MPL-2.0.

//go:build linux

package tlsdecoy

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/firefoxtls"
)

// tap is the connection uTLS writes to: it keeps each Write, so a test sees
// exactly what the decoy layer sees.
type tap struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
}

func (c *tap) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// TestUTLSWritesTheWholeClientHello is the proof the layer depends on: on the
// real path (firefoxtls.Handshake, the hello the core sends to Mozilla), the
// first Write the decoy layer sees holds one whole ClientHello record. If
// uTLS split it, the layer would fall back and send no decoy.
func TestUTLSWritesTheWholeClientHello(t *testing.T) {
	for _, alpn := range [][]string{{"h2"}, {"http/1.1"}} {
		t.Run(alpn[0], func(t *testing.T) {
			roots, cert := testCertificate(t, "decoy.example")
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 4096)
				_, _ = conn.Read(buf)
				conn.Close()
			}()
			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			decoy, err := newDecoyConn(raw, &decoyOption{method: decoySNI, decoy: "chatgpt.com", mode: dropTTL, ttl: 64})
			if err != nil {
				t.Fatal(err)
			}
			var events []string
			decoyTrace = func(e string) { events = append(events, e) }
			t.Cleanup(func() { decoyTrace = nil })
			seen := &tap{Conn: decoy}
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			_, _ = firefoxtls.Handshake(ctx, seen, "decoy.example", roots, nil, alpn...)

			seen.mu.Lock()
			writes := seen.writes
			seen.mu.Unlock()
			if len(writes) == 0 {
				t.Fatal("uTLS wrote nothing")
			}
			first := writes[0]
			if len(first) < tlsRecordHeader || first[0] != tlsHandshakeRecord {
				t.Fatalf("the first write is no handshake record: %x", first[:min(8, len(first))])
			}
			if whole := tlsRecordEnd(first); whole != len(first) {
				t.Fatalf("the first write holds %d of the %d bytes of the ClientHello: uTLS split it", len(first), whole)
			}
			if len(events) == 0 || events[0] != "decoy" {
				t.Fatalf("the layer saw %v: it sent no decoy for the real hello", events)
			}
		})
	}
}
