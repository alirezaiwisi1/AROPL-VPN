//go:build linux

package tlsdecoy

import (
	"net"
	"syscall"
	"testing"
	"time"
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
	if got := Wrap(failedNetwork, "example.com"); got != nil {
		t.Fatalf("Wrap on a cooling-down network returned %T", got)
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
