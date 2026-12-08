package evasion

import "testing"

// A network without a key (Android 10+) keeps and gets the tunnel that last
// worked anywhere; a known network keeps its own.
func TestWaysAnyNetwork(t *testing.T) {
	dir, n := t.TempDir(), noNetworks{}
	n.Ready(dir, "", "masque")
	if got := n.Start(dir, ""); got != "masque" {
		t.Fatalf("no key: %q", got)
	}
	n.Ready(dir, "op1", "gool")
	n.Ready(dir, "op2", "plain")
	if a, b, c := n.Start(dir, "op1"), n.Start(dir, "new"), n.Start(dir, ""); a != "gool" || b != "plain" || c != "plain" {
		t.Fatalf("op1=%q new=%q none=%q", a, b, c)
	}
}

// WARP through Mozilla is kept for its own network only, never as the way
// for networks not seen before ("*"): there Mozilla may need WARP itself.
func TestViaMozillaKeptForItsNetworkOnly(t *testing.T) {
	dir := t.TempDir()
	var n noNetworks
	n.Ready(dir, "mci", "fragment")
	n.Ready(dir, "mci", ViaMozilla)
	if got := n.Start(dir, "mci"); got != ViaMozilla {
		t.Fatalf("mci: %q", got)
	}
	if got := n.Start(dir, "new"); got != "fragment" {
		t.Fatalf("an unseen network starts with %q", got)
	}
}
