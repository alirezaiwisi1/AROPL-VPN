//go:build linux

package tlsdecoy

import (
	"bytes"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/hellosplit"
	"golang.org/x/sys/unix"
)

type localOverrideConn struct {
	net.Conn
	local net.Addr
}

func (c *localOverrideConn) LocalAddr() net.Addr { return c.local }

func (c *localOverrideConn) SyscallConn() (syscall.RawConn, error) {
	return c.Conn.(syscall.Conn).SyscallConn()
}

func networkTestConn(t *testing.T, local string) net.Conn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return &localOverrideConn{Conn: client, local: &net.TCPAddr{IP: net.ParseIP(local), Port: 12345}}
}

func TestWrapUsesNetworkCooldownAndResumes(t *testing.T) {
	oldCache, oldConfig := ttls, configured.Load()
	now := time.Now()
	ttls = newTTLCache()
	ttls.now = func() time.Time { return now }
	Set(Config{On: true})
	t.Cleanup(func() { ttls = oldCache; configured.Store(oldConfig) })

	failedNetwork := networkTestConn(t, "192.0.2.7")
	key := ttlKey(failedNetwork.LocalAddr(), failedNetwork.RemoteAddr())
	ttls.decoyTTL(key, func() int { return 12 })
	for range networkFailLimit {
		ttls.failed(key, ttls.settled(key).ttl())
	}
	if got := Wrap(failedNetwork, "example.com"); got == nil {
		t.Fatal("Wrap on a cooling-down network returned nil instead of a hello-split wrapper")
	} else {
		_ = got.Close()
	}

	otherNetwork := networkTestConn(t, "192.0.2.8")
	if got := Wrap(otherNetwork, "example.com"); got == nil {
		t.Fatal("a different local IP inherited the cooldown")
	} else {
		_ = got.Close()
	}

	now = now.Add(networkPause)
	if got := Wrap(failedNetwork, "example.com"); got == nil {
		t.Fatal("Wrap did not resume decoys after the cooldown")
	} else {
		_ = got.Close()
	}
}

func TestWrapUsesRecordSplitAfterRepeatedTTLReaches(t *testing.T) {
	oldCache, oldConfig, oldMode := ttls, configured.Load(), hellosplit.Mode()
	now := time.Now()
	ttls = newTTLCache()
	ttls.now = func() time.Time { return now }
	Set(Config{On: true})
	hellosplit.Set(hellosplit.Auto)
	t.Cleanup(func() { ttls = oldCache; configured.Store(oldConfig); hellosplit.Set(oldMode) })

	const local = "192.0.2.9"
	key := local + ">203.0.113.10:443"
	ttls.decoyTTL(key, func() int { return 12 })
	for range networkFailLimit {
		attempt := &decoyAttempt{kind: dropTTL, used: ttls.settled(key).ttl()}
		conn := &decoyConn{key: key}
		conn.reportReached(attempt, dropTTL)
		// The ServerHello answering the decoy is not a working user connection.
		conn.verdict(nil, &unix.TCPInfo{}, &unix.TCPInfo{Bytes_received: 2}, attempt)
	}
	if blocked, _ := ttls.networkBlocked(local); !blocked {
		t.Fatal("repeated TTL reaches did not start the network cooldown")
	}

	real := clientHello(t, "a.example")
	want := helloSplitWire(t, real, hellosplit.Record)
	client, peer := net.Pipe()
	defer peer.Close()
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	conn := &localOverrideConn{Conn: client, local: &net.TCPAddr{IP: net.ParseIP(local)}}
	wrapped := Wrap(conn, "example.com")
	if wrapped == nil {
		t.Fatal("Wrap returned nil during the cooldown")
	}

	done := make(chan error, 1)
	go func() {
		n, err := wrapped.Write(real)
		if err == nil && n != len(real) {
			err = io.ErrShortWrite
		}
		_ = wrapped.Close()
		done <- err
	}()
	got, err := io.ReadAll(peer)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("cooldown wire bytes differ from record framing: got %d bytes, want %d", len(got), len(want))
	}
}
