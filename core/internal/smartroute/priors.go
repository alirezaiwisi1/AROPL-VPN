package smartroute

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
	"github.com/armanlife/arman-vpn-client/core/internal/signing"
)

// PriorsURL is where the optional signed file lives (docs/smart-route/SPEC.md
// §7.2).
const PriorsURL = "https://raw.githubusercontent.com/alirezaiwisi1/AROPL-VPN/main/docs/smart-route/priors.json"

// The prior file's bounds (SPEC §7.2, §7.3).
const (
	PriorsMaxBytes      = 64 << 10
	PriorsMaxLadders    = 40
	PriorsMaxCandidates = 6
	PriorsMaxNames      = 3
)

// priorFile is the file's shape.
type priorFile struct {
	Version   int           `json:"version"`
	Issued    time.Time     `json:"issued"`
	Expires   time.Time     `json:"expires"`
	Ladders   []priorLadder `json:"ladders"`
	FakeSNIs  []string      `json:"fake_snis"`
	Signature string        `json:"signature"`
}

type priorLadder struct {
	Key   string   `json:"key"`
	Order []string `json:"order"`
	Why   string   `json:"why"`
}

// Priors is what a valid file may set: the order for a key, and the fake
// names. It never carries an address, a token or a user identifier.
type Priors struct {
	Rungs []rung
	Names []string
}

// ParsePriors checks a prior file whole: the signature, the expiry, the
// bounds, the candidate IDs and the names. Any error means the file is
// dropped, and the built-in table stays.
func ParsePriors(data []byte, now time.Time) (*Priors, error) {
	if len(data) > PriorsMaxBytes {
		return nil, fmt.Errorf("priors: %d bytes, at most %d", len(data), PriorsMaxBytes)
	}
	var f priorFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("priors: %w", err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("priors: version %d is not 1", f.Version)
	}
	if !f.Expires.IsZero() && now.After(f.Expires) {
		return nil, fmt.Errorf("priors: expired %s", f.Expires.Format(time.RFC3339))
	}
	if len(f.Ladders) > PriorsMaxLadders {
		return nil, fmt.Errorf("priors: %d ladders, at most %d", len(f.Ladders), PriorsMaxLadders)
	}
	if len(f.FakeSNIs) > PriorsMaxNames {
		return nil, fmt.Errorf("priors: %d names, at most %d", len(f.FakeSNIs), PriorsMaxNames)
	}
	if err := verifyPriors(data, f.Signature); err != nil {
		return nil, err
	}
	p := &Priors{}
	for _, l := range f.Ladders {
		if len(l.Order) == 0 || len(l.Order) > PriorsMaxCandidates {
			return nil, fmt.Errorf("priors: ladder %q has %d candidates", l.Key, len(l.Order))
		}
		why := l.Why
		if why == "" {
			why = Why(l.Key)
		}
		row := rung{Key: l.Key, Why: why}
		for _, id := range l.Order {
			c, ok := ByID(id)
			if !ok {
				return nil, fmt.Errorf("priors: %q is not a candidate of this build", id)
			}
			row.Order = append(row.Order, c.ID)
		}
		p.Rungs = append(p.Rungs, row)
	}
	for _, name := range f.FakeSNIs {
		if isIP(name) || !evasion.ValidSNI(name) {
			return nil, fmt.Errorf("priors: %q is not a host name", name)
		}
		p.Names = append(p.Names, name)
	}
	return p, nil
}

// isIP reports whether s is an address, which a server name may not be.
func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// verifyPriors checks the signature over the canonical object: the JSON with
// its keys sorted and the signature removed.
func verifyPriors(data []byte, signature string) error {
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return fmt.Errorf("priors: %w", err)
	}
	delete(obj, "signature")
	canonical, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("priors: %w", err)
	}
	if err := signing.Verify(canonical, []byte(signature)); err != nil {
		return fmt.Errorf("priors: %w", err)
	}
	return nil
}

// ApplyPriors checks the file and, when it is good, makes its order the
// table's (the memory still wins over it). An error leaves the table alone.
func ApplyPriors(data []byte, now time.Time) (*Priors, error) {
	p, err := ParsePriors(data, now)
	if err != nil {
		return nil, err
	}
	if len(p.Rungs) > 0 {
		rows := append([]rung(nil), ladders...)
		for _, row := range p.Rungs {
			replaced := false
			for i := range rows {
				if rows[i].Key == row.Key {
					rows[i], replaced = row, true
				}
			}
			if !replaced {
				rows = append(rows, row)
			}
		}
		SetOverrides(rows)
	}
	return p, nil
}

// CanonicalJSON is the signed form of a prior file: keys sorted, signature
// removed. The tools that make the file use it.
func CanonicalJSON(data []byte) ([]byte, error) {
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, err
	}
	delete(obj, "signature")
	return json.Marshal(obj)
}

// ErrNoPriorsKey is the signing package's error when the build has no key.
var ErrNoPriorsKey = signing.ErrNoKey
