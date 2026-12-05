package service

import "testing"

// In the phone's VPN mode the engine opens no listener of its own for other
// apps: only the TUN listener, with its random login, reaches it.
func TestEngineWithoutUserProxyOpensNoListener(t *testing.T) {
	d := newTestDaemon(t)
	addTestAccount(t, d, "a")
	for _, open := range []bool{false, true} {
		d.SetUserProxy(open)
		e, err := d.startEngine()
		if err != nil {
			t.Fatal(err)
		}
		if got := e.listenAddr() != ""; got != open {
			t.Fatalf("user proxy %v: listener open %v", open, got)
		}
		if e.tunSOCKS == nil {
			t.Fatal("the TUN server must exist either way")
		}
		e.stop()
	}
}
