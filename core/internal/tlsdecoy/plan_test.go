// Copyright (c) 2026 parsa222 and the PattNG contributors.
// Ported from patterniha/xray-core transport/internet/decoy (MPL-2.0),
// commit 5db20fafccfbe98c9209d330e64dbdefe3983c35; see LICENSE-MPL-2.0.

package tlsdecoy

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
)

// clientHello is the ClientHello crypto/tls writes for name.
func clientHello(t *testing.T, name string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_ = tls.Client(client, &tls.Config{ServerName: name, NextProtos: []string{"h2"}}).Handshake()
	}()
	buf := make([]byte, 8192)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// sniOf is the server name in a ClientHello record, for the tests only.
func sniOf(t *testing.T, hello []byte) string {
	t.Helper()
	start, end, ok := sniSpan(hello)
	if !ok {
		t.Fatalf("no server name in %d bytes starting %x", len(hello), hello[:min(6, len(hello))])
	}
	return string(hello[start:end])
}

// message is the handshake bytes of b without the record headers, so two
// framings of one ClientHello compare equal.
func message(t *testing.T, b []byte) []byte {
	t.Helper()
	var out []byte
	for len(b) > 0 {
		if len(b) < tlsRecordHeader || b[0] != tlsHandshakeRecord {
			t.Fatalf("not a handshake record: %x", b[:min(6, len(b))])
		}
		n := tlsRecordEnd(b)
		if n > len(b) {
			t.Fatalf("a record says %d bytes, %d are there", n, len(b))
		}
		out = append(out, b[tlsRecordHeader:n]...)
		b = b[n:]
	}
	return out
}

func TestPlanKeepsTheHelloAndRenamesTheName(t *testing.T) {
	real := clientHello(t, "p.m1.fastly-masque.net")
	if got := sniOf(t, real); got != "p.m1.fastly-masque.net" {
		t.Fatalf("the test hello names %q", got)
	}
	for _, method := range []struct {
		name string
		m    decoyMethod
	}{
		{"hellostart", decoySNI},
		{"fullhello", decoyRecord},
		{"clienthello", decoyHello},
		{"hostname", decoyName},
	} {
		t.Run(method.name, func(t *testing.T) {
			plan, ok, err := buildDecoyPlan(real, &decoyOption{method: method.m, decoy: "chatgpt.com", mode: dropTTL, ttl: 64})
			if err != nil || !ok {
				t.Fatalf("buildDecoyPlan = %v, %v", ok, err)
			}
			// The decoy takes the real bytes' place in the queue, so the two
			// must be the same length.
			if len(plan.decoy) != len(plan.real) {
				t.Fatalf("the decoy is %d bytes, the real bytes %d", len(plan.decoy), len(plan.real))
			}
			got := sniOf(t, append(append([]byte(nil), plan.pre...), plan.decoy...))
			if method.m == decoyName {
				if !bytes.HasSuffix([]byte(got), []byte("chatgpt.com")) {
					t.Fatalf("the name-only decoy names %q", got)
				}
			} else if got != "chatgpt.com" {
				t.Fatalf("%s names %q in the decoy", method.name, got)
			}
			// What the server gets after the swap is the same handshake.
			whole := append(append(append([]byte(nil), plan.pre...), plan.real...), plan.tail...)
			if !bytes.Equal(message(t, whole), message(t, real)) {
				t.Fatalf("%s changed the handshake bytes", method.name)
			}
			if method.m == decoySNI || method.m == decoyName {
				// One record in, one record out: the length stays.
				if len(plan.pre)+len(plan.decoy)+len(plan.tail) != len(real) {
					t.Fatalf("%s makes %d bytes of %d", method.name, len(plan.pre)+len(plan.decoy)+len(plan.tail), len(real))
				}
			}
		})
	}
}

func TestPlanWithoutAServerNameIsNoPlan(t *testing.T) {
	// An IP address as the name sends no SNI.
	hello := clientHello(t, "192.0.2.1")
	plan, ok, err := buildDecoyPlan(hello, &decoyOption{method: decoySNI, decoy: "chatgpt.com", mode: dropTTL, ttl: 64})
	if ok || err != nil || plan.how != "" {
		t.Fatalf("a hello without a name gave ok=%v how=%q err=%v", ok, plan.how, err)
	}
}

func TestPlanCutInsideTheNameIsNoPlan(t *testing.T) {
	hello := clientHello(t, "p.m1.fastly-masque.net")
	start, _, ok := sniSpan(hello)
	if !ok {
		t.Fatal("no name in the test hello")
	}
	_, ok, err := buildDecoyPlan(hello[:start+3], &decoyOption{method: decoySNI, decoy: "chatgpt.com", mode: dropTTL, ttl: 64})
	if ok || err != nil {
		t.Fatalf("a record cut inside the name gave ok=%v err=%v", ok, err)
	}
}

func TestValidName(t *testing.T) {
	for _, name := range []string{"chatgpt.com", "www.chess.com", "a-b.example"} {
		if !ValidName(name) {
			t.Errorf("%q is refused", name)
		}
	}
	for _, name := range []string{"", "192.0.2.1", "a..b", "a b.com", string(make([]byte, 254))} {
		if ValidName(name) {
			t.Errorf("%q is accepted", name)
		}
	}
}
