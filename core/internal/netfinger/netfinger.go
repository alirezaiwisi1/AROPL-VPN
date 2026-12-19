// Package netfinger names the network a connection leaves from, as far as
// the device can tell without asking anyone: the kind of network, the
// operator's MCC/MNC on a phone, and the /24 of the default route. The
// name is the key the memory and the probe ladder keep their knowledge
// under; nothing in it leaves the device.
package netfinger

import (
	"net/netip"
	"strings"
	"sync/atomic"
)

// The network kinds Android reports (ConnectivityManager's transports).
const (
	KindCellular = "cellular"
	KindWiFi     = "wifi"
	KindEthernet = "ethernet"
	// KindUnknown is a network that is not named: a VPN tunnel, a kind this
	// build does not know, or none at all.
	KindUnknown = ""
)

// Identity is the network as the client sees it. It is device-local.
type Identity struct {
	Kind     string       // cellular, wifi, ethernet, unknown
	MCCMNC   string       // 5 digits, cellular only
	Operator string       // display only
	Local24  netip.Prefix // default route's IPv4 /24, zero when unknown
}

// Key is the key the memory and the probe ladder use.
//
//	cellular with MCC/MNC  -> "cell:43235"
//	cellular without       -> "cell:?"
//	wifi/ethernet          -> "wifi:198.51.100."  (the /24 of the default route; no SSID, no MAC)
//	nothing known          -> "unknown"
//
// MCC/MNC tells the operator, and Iran's MNC ranges are stable: 43235
// Irancell, 43211 MCI, 43220 RighTel, 43214 TCI. The Wi-Fi key is the /24
// because it tells "this network" apart from another without storing an
// SSID or a MAC; it is not an ISP identity, and this package does not
// pretend it is.
func Key(id Identity) string {
	n := Normalize(id)
	switch n.Kind {
	case KindCellular:
		if n.MCCMNC != "" {
			return "cell:" + n.MCCMNC
		}
		return "cell:?"
	case KindWiFi, KindEthernet:
		return "wifi:" + firstThreeOctets(id.Local24)
	}
	return "unknown"
}

// firstThreeOctets is the /24 of p as "198.51.100." (the last dot is the
// ladder table's separator), "" when p is not a usable IPv4 prefix.
func firstThreeOctets(p netip.Prefix) string {
	p = p.Masked()
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() != 24 {
		return ""
	}
	a := p.Addr().As4()
	return itoa(int(a[0])) + "." + itoa(int(a[1])) + "." + itoa(int(a[2])) + "."
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [3]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// Normalize returns id with its kind and its MCC/MNC cleaned: an unknown
// kind is KindUnknown, and an MCC/MNC that is not 5 digits is dropped (a
// SIM that is absent, roaming, or an operator Android does not name gives
// ""). Nothing else is changed.
func Normalize(id Identity) Identity {
	switch strings.ToLower(strings.TrimSpace(id.Kind)) {
	case KindCellular:
		id.Kind = KindCellular
	case KindWiFi:
		id.Kind = KindWiFi
	case KindEthernet:
		id.Kind = KindEthernet
	default:
		id.Kind = KindUnknown
	}
	if !fiveDigits(id.MCCMNC) {
		id.MCCMNC = ""
	}
	if id.Kind != KindCellular {
		id.MCCMNC = ""
	}
	if id.Kind == KindUnknown {
		id.Operator = ""
	}
	return id
}

// fiveDigits reports whether s is an MCC and an MNC: five ASCII digits.
func fiveDigits(s string) bool {
	if len(s) != 5 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// current is the identity the host last reported. It is read by the
// daemon's status line and, later, by Smart Route; the Android side sets it
// (mobile.SetNetworkIdentity).
var current atomic.Pointer[Identity]

// Set records the identity the host reported. It never touches the
// network. A changed kind or MCC/MNC is a new network.
func Set(id Identity) {
	n := Normalize(id)
	current.Store(&n)
}

// Get is the identity last set; the zero Identity when none was.
func Get() Identity {
	if p := current.Load(); p != nil {
		return *p
	}
	return Identity{}
}
