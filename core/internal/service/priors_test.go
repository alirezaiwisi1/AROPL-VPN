package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/signing"
	"github.com/armanlife/arman-vpn-client/core/internal/smartroute"
)

// signedPriors makes a valid prior file for the test build's key.
func signedPriors(t *testing.T) []byte {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signing.Key = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { signing.Key = "" })
	obj := map[string]any{
		"version": 1,
		"issued":  "2026-12-19T00:00:00Z",
		"expires": "2027-03-19T00:00:00Z",
		"ladders": []any{
			map[string]any{"key": "cell:43235", "order": []any{"mozilla-h2-decoy"}, "why": "test"},
		},
		"fake_snis": []any{"chatgpt.com"},
	}
	canonical, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	obj["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, canonical))
	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestPriorsOffMakesNoRequest is criterion 7.5.1: with the setting off, no
// request goes out and the built-in table stays.
func TestPriorsOffMakesNoRequest(t *testing.T) {
	var requests int
	setCoreControlPlane(t, func(*http.Request) (*http.Response, error) {
		requests++
		return nil, io.ErrUnexpectedEOF
	})
	smartroute.ResetOverrides()
	t.Cleanup(smartroute.ResetOverrides)
	d := newTestDaemon(t)
	d.cfg.Network.SmartRoutePriors = false
	d.runPriors(context.Background())
	if requests != 0 {
		t.Fatalf("%d requests went out with the setting off", requests)
	}
}

// TestPriorsCacheIsApplied checks the start without the network: the cache is
// used, the table takes its order, and no request is made.
func TestPriorsCacheIsApplied(t *testing.T) {
	setCoreControlPlane(t, func(*http.Request) (*http.Response, error) {
		t.Fatal("the cache test made a request")
		return nil, io.ErrUnexpectedEOF
	})
	smartroute.ResetOverrides()
	t.Cleanup(smartroute.ResetOverrides)
	d := newTestDaemon(t)
	data := signedPriors(t)
	cache, err := json.Marshal(priorsCache{Fetched: time.Now(), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.priorsPath(), cache, 0o600); err != nil {
		t.Fatal(err)
	}
	d.loadPriors()
	if got := smartroute.Ladder("cell:43235")[0].ID; got != "mozilla-h2-decoy" {
		t.Fatalf("the cached order is not used: %q", got)
	}
}

// TestFetchedPriorsAreSaved checks the fetch path end to end against a stub
// control plane.
func TestFetchedPriorsAreSaved(t *testing.T) {
	data := signedPriors(t)
	setCoreControlPlane(t, func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data)), Header: http.Header{}, Request: r}, nil
	})
	smartroute.ResetOverrides()
	t.Cleanup(smartroute.ResetOverrides)
	d := newTestDaemon(t)
	d.cfg.Network.SmartRoutePriors = true
	d.runPriors(context.Background())
	if got := smartroute.Ladder("cell:43235")[0].ID; got != "mozilla-h2-decoy" {
		t.Fatalf("the fetched order is not used: %q", got)
	}
	if _, err := os.Stat(d.priorsPath()); err != nil {
		t.Fatalf("the cache was not written: %v", err)
	}
}
