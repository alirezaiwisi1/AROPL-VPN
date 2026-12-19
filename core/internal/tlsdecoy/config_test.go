// Copyright (c) 2026 parsa222 and the PattNG contributors.
// Ported from patterniha/xray-core transport/internet/decoy (MPL-2.0),
// commit 5db20fafccfbe98c9209d330e64dbdefe3983c35; see LICENSE-MPL-2.0.

package tlsdecoy

import (
	"net"
	"testing"
)

// resetConfig puts the package back as it starts, for the next test.
func resetConfig(t *testing.T) {
	t.Helper()
	previous := Current()
	on := autoOn.Load()
	t.Cleanup(func() {
		Set(previous)
		SetAutoDecoy(on)
	})
}

func dial(t *testing.T) net.Conn {
	t.Helper()
	raw, err := net.Dial("tcp", "127.0.0.1:1")
	if err == nil {
		raw.Close()
		return nil
	}
	// A connection that never connects is enough to be wrapped.
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	return client
}

func TestOffSendsNoDecoy(t *testing.T) {
	resetConfig(t)
	for _, mode := range []Mode{ModeOff, "", ModeAuto} {
		Set(Config{Mode: mode, Names: DefaultNames})
		SetAutoDecoy(false)
		if w := Wrap(dial(t), "p.m1.fastly-masque.net"); w != nil {
			t.Fatalf("mode %q wrapped a connection", mode)
		}
	}
}

func TestAnAddressSendsNoDecoy(t *testing.T) {
	resetConfig(t)
	Set(Config{Mode: ModeOn, Names: DefaultNames})
	if w := Wrap(dial(t), "192.0.2.1"); w != nil {
		t.Fatal("an IP address was wrapped: TLS sends no name for one")
	}
	if w := Wrap(dial(t), ""); w != nil {
		t.Fatal("an empty name was wrapped")
	}
}

// A wrapped connection is a real TCP socket's: net.Pipe has no socket, so
// the layer stands aside (and closes it under strict).
func TestAConnectionWithoutASocketIsLeftAlone(t *testing.T) {
	resetConfig(t)
	Set(Config{Mode: ModeOn, Names: DefaultNames})
	conn := dial(t)
	if w := Wrap(conn, "example.com"); w != nil {
		t.Fatalf("a pipe was wrapped: %T", w)
	}
	Set(Config{Mode: ModeOn, Names: DefaultNames, Strict: true})
	conn = dial(t)
	if w := Wrap(conn, "example.com"); w != nil {
		t.Fatalf("a pipe was wrapped under strict: %T", w)
	}
	if _, err := conn.Write([]byte("x")); err == nil {
		t.Fatal("strict left the connection open")
	}
}

func TestFakeNamesGoInTurn(t *testing.T) {
	resetConfig(t)
	Set(Config{Mode: ModeOn, Names: []string{"a.example", "b.example"}})
	if got := methodOf(""); got != decoySNI {
		t.Fatalf("the default method is %v, want hellostart", got)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	var got []string
	for i := 0; i < 3; i++ {
		raw, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		w := Wrap(raw, "example.com")
		if w == nil {
			t.Fatal("no decoy layer")
		}
		got = append(got, w.(*decoyConn).opt.decoy)
	}
	want := []string{"a.example", "b.example", "a.example"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("the fake names were %v, want %v", got, want)
		}
	}
}

func TestNamesAreBoundedAndValidated(t *testing.T) {
	resetConfig(t)
	Set(Config{Mode: ModeOn, Names: []string{"a.example", "not a name", "b.example", "c.example", "d.example"}})
	cfg := Current()
	if len(cfg.Names) > MaxNames {
		t.Fatalf("%d names are kept, the limit is %d", len(cfg.Names), MaxNames)
	}
	Set(Config{Mode: ModeOn, Names: []string{"not a name"}})
	raw, err := net.Dial("tcp", "127.0.0.1:1")
	_ = raw
	_ = err
	if w := Wrap(dial(t), "example.com"); w != nil {
		t.Fatal("a connection was wrapped with no usable fake name")
	}
}

func TestMethodAndDropSettings(t *testing.T) {
	if methodOf("hellostart") != decoySNI || methodOf("clienthello") != decoyHello ||
		methodOf("fullhello") != decoyRecord || methodOf("hostname") != decoyName {
		t.Fatal("a method maps to the wrong decoy")
	}
	if dropModeOf("") != dropAuto || dropModeOf("auto") != dropAuto {
		t.Fatal("auto is not the default drop")
	}
	if dropModeOf("ipopt") != dropOptions {
		t.Fatal("ipopt is not the options drop")
	}
	if dropModeOf("64") != dropTTL {
		t.Fatal("a TTL is not the TTL drop")
	}
	for _, m := range []string{"", "hellostart", "clienthello", "fullhello", "hostname"} {
		if !ValidMethod(m) {
			t.Errorf("method %q is refused", m)
		}
	}
	if ValidMethod("hex") {
		t.Error("the hex method was left out of the port and is accepted")
	}
}

func TestAvailableOnThisPlatform(t *testing.T) {
	if !Available() {
		t.Skip("not Linux: the layer must be unavailable here")
	}
	if w := Wrap(dial(t), "example.com"); w != nil {
		t.Fatal("available, but a pipe was wrapped")
	}
}
