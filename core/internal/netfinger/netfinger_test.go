package netfinger

import (
	"net/netip"
	"testing"
)

func TestKeyOfEachNetwork(t *testing.T) {
	tests := []struct {
		name string
		id   Identity
		want string
	}{
		{"irancell", Identity{Kind: "cellular", MCCMNC: "43235", Operator: "Irancell"}, "cell:43235"},
		{"mci", Identity{Kind: "cellular", MCCMNC: "43211"}, "cell:43211"},
		{"cellular without a name", Identity{Kind: "cellular"}, "cell:?"},
		{"wifi", Identity{Kind: "wifi", Local24: netip.MustParsePrefix("198.51.100.0/24")}, "wifi:198.51.100."},
		{"ethernet is a fixed network too", Identity{Kind: "ethernet", Local24: netip.MustParsePrefix("10.1.2.0/24")}, "wifi:10.1.2."},
		{"wifi without a route", Identity{Kind: "wifi"}, "wifi:"},
		{"nothing known", Identity{}, "unknown"},
		{"a kind this build does not know", Identity{Kind: "vpn"}, "unknown"},
		{"a /16 is not a /24, so it names nothing", Identity{Kind: "wifi", Local24: netip.MustParsePrefix("10.1.0.0/16")}, "wifi:"},
		{"an ipv6 prefix names no wifi", Identity{Kind: "wifi", Local24: netip.MustParsePrefix("2001:db8::/64")}, "wifi:"},
		{"an mcc on wifi is not kept", Identity{Kind: "wifi", MCCMNC: "43235", Local24: netip.MustParsePrefix("192.0.2.0/24")}, "wifi:192.0.2."},
		{"a short operator code is no name", Identity{Kind: "cellular", MCCMNC: "4323"}, "cell:?"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Key(tt.id); got != tt.want {
				t.Fatalf("Key(%+v) = %q, want %q", tt.id, got, tt.want)
			}
		})
	}
}

// The key is stored, never the SSID, the MAC, the IMSI, the IMEI or a full
// address: two addresses of one /24 give one key.
func TestKeyKeepsNoAddressBeyondThe24(t *testing.T) {
	a := Identity{Kind: "wifi", Local24: netip.MustParsePrefix("198.51.100.0/24")}
	b := Identity{Kind: "wifi", Local24: netip.MustParsePrefix("198.51.100.7/24")}
	if Key(a) != Key(b) {
		t.Fatalf("two prefixes of one /24 gave %q and %q", Key(a), Key(b))
	}
}

func TestNormalizeDropsWhatItCannotUse(t *testing.T) {
	got := Normalize(Identity{Kind: "CELLULAR", MCCMNC: "43235", Operator: "Irancell", Local24: netip.MustParsePrefix("10.0.0.0/24")})
	if got.Kind != KindCellular || got.MCCMNC != "43235" || got.Operator != "Irancell" {
		t.Fatalf("Normalize kept %+v", got)
	}
	got = Normalize(Identity{Kind: "cellular", MCCMNC: "4323x"})
	if got.MCCMNC != "" {
		t.Fatalf("Normalize kept a wrong operator code %q", got.MCCMNC)
	}
	got = Normalize(Identity{Kind: "vpn", MCCMNC: "43235", Operator: "Irancell"})
	if got.Kind != KindUnknown || got.MCCMNC != "" || got.Operator != "" {
		t.Fatalf("Normalize kept %+v for an unknown kind", got)
	}
}

func TestSetAndGet(t *testing.T) {
	Set(Identity{Kind: "cellular", MCCMNC: "43211", Operator: "MCI"})
	if got := Get(); got.Kind != KindCellular || got.MCCMNC != "43211" {
		t.Fatalf("Get() = %+v", got)
	}
	Set(Identity{})
	if got := Get(); got.Kind != KindUnknown || got.MCCMNC != "" {
		t.Fatalf("Get() after a reset = %+v", got)
	}
}
