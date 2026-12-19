package smartroute

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/signing"
)

// signedPrioirs makes a prior file signed with a test key, and installs that
// key as the build's.
func signedPriors(t *testing.T, obj map[string]any) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signing.Key = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { signing.Key = "" })
	canonical, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical))
	obj["signature"] = sig
	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func priorObject() map[string]any {
	return map[string]any{
		"version": 1,
		"issued":  "2026-12-19T00:00:00Z",
		"expires": "2027-03-19T00:00:00Z",
		"ladders": []any{
			map[string]any{"key": "cell:43235", "order": []any{"mozilla-h2-decoy", "mozilla-h2"}, "why": "Irancell: spoof first"},
		},
		"fake_snis": []any{"chatgpt.com"},
	}
}

// TestGoodPriorsReplaceTheOrder is criterion 7.5: a signed file's order is
// used, and the memory still wins over it.
func TestGoodPriorsReplaceTheOrder(t *testing.T) {
	ResetOverrides()
	t.Cleanup(ResetOverrides)
	data := signedPriors(t, priorObject())
	p, err := ApplyPriors(data, t0)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if len(p.Rungs) != 1 || len(p.Names) != 1 {
		t.Fatalf("priors = %+v", p)
	}
	if got := Ladder("cell:43235")[0].ID; got != "mozilla-h2-decoy" {
		t.Fatalf("first = %q, want the prior's order", got)
	}
	s, _ := newTestSupervisor(t, true)
	winner, _ := ByID("mozilla-h2")
	s.Report("cell:43235", winner, true, 100*time.Millisecond)
	s.Report("cell:43235", winner, true, 100*time.Millisecond)
	if got, _ := s.Choose("cell:43235"); got.ID != "mozilla-h2" {
		t.Fatalf("the prior overrode the device winner: %q", got.ID)
	}
}

// TestBadSignatureIsIgnored is criterion 7.5.2.
func TestBadSignatureIsIgnored(t *testing.T) {
	ResetOverrides()
	t.Cleanup(ResetOverrides)
	data := signedPriors(t, priorObject())
	// Change the order after signing.
	tampered := strings.Replace(string(data), "mozilla-h2-decoy", "mozilla-h1", 1)
	if _, err := ApplyPriors([]byte(tampered), t0); err == nil {
		t.Fatal("a tampered file was accepted")
	}
	if got := Ladder("cell:43235")[0].ID; got != "mozilla-h2" {
		t.Fatalf("the built-in table changed: %q", got)
	}
}

// TestBoundsRejectTheWholeFile is criterion 7.5.3.
func TestBoundsRejectTheWholeFile(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"unknown candidate": func(o map[string]any) {
			o["ladders"] = []any{map[string]any{"key": "cell:43235", "order": []any{"mozilla-h9"}}}
		},
		"41 ladders": func(o map[string]any) {
			rows := make([]any, 41)
			for i := range rows {
				rows[i] = map[string]any{"key": "cell:1", "order": []any{"mozilla-h2"}}
			}
			o["ladders"] = rows
		},
		"an address as a name": func(o map[string]any) {
			o["fake_snis"] = []any{"1.2.3.4"}
		},
		"expired": func(o map[string]any) {
			o["expires"] = "2026-01-01T00:00:00Z"
		},
	} {
		t.Run(name, func(t *testing.T) {
			obj := priorObject()
			mutate(obj)
			if _, err := ParsePriors(signedPriors(t, obj), t0); err == nil {
				t.Fatal("the file was accepted")
			}
		})
	}
}

// TestNoKeyRejectsEveryFile is the build with no update key.
func TestNoKeyRejectsEveryFile(t *testing.T) {
	signing.Key = ""
	if _, err := ParsePriors([]byte(`{"version":1,"ladders":[],"signature":"x"}`), t0); err == nil {
		t.Fatal("a file was accepted without a key")
	}
}
