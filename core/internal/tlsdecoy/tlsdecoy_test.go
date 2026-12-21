package tlsdecoy

import (
	"net"
	"testing"
)

// Off, a name that is an IP, and a connection that is no socket all leave
// the connection to the caller (nil); a bad fake name falls back to the
// default one.
func TestWrapOnlyWhenItCan(t *testing.T) {
	t.Cleanup(func() { Set(Config{}) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	Set(Config{On: false})
	if Wrap(conn, "example.com") != nil || On() {
		t.Fatal("off wrapped a connection")
	}
	Set(Config{On: true, Name: "not a name"})
	if got := configured.Load().Name; got != DefaultName {
		t.Fatalf("fake name %q, want %q", got, DefaultName)
	}
	if Wrap(conn, "192.0.2.1") != nil {
		t.Fatal("an IP has no server name to hide")
	}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if Wrap(a, "example.com") != nil {
		t.Fatal("a connection without a socket was wrapped")
	}
	if got := Wrap(conn, "example.com") != nil; got != Available() {
		t.Fatalf("on a TCP socket wrapped=%t, available=%t", got, Available())
	}
}
