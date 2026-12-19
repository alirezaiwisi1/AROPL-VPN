package mobile

import (
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/netfinger"
)

func TestSetNetworkIdentityReachesTheCore(t *testing.T) {
	SetNetworkIdentity("cellular", "43235", "Irancell")
	if got, want := NetworkIdentity(), "cellular|43235|Irancell"; got != want {
		t.Fatalf("NetworkIdentity() = %q, want %q", got, want)
	}
	if key := netfinger.Key(netfinger.Get()); key != "cell:43235" {
		t.Fatalf("the memory key is %q, want cell:43235", key)
	}
	SetNetworkIdentity("", "", "")
	if got, want := NetworkIdentity(), "||"; got != want {
		t.Fatalf("NetworkIdentity() after a lost network = %q, want %q", got, want)
	}
	SetNetworkIdentity("wifi", "43235", "Irancell")
	if got, want := NetworkIdentity(), "wifi||Irancell"; got != want {
		t.Fatalf("NetworkIdentity() on wifi = %q, want %q: an operator code on wifi is dropped", got, want)
	}
}
