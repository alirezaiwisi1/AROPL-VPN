package service

import (
	"context"
	"testing"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
)

// lookupProfile is a profile whose operator lookup always fails, counting
// the lookups.
type lookupProfile struct {
	stubProfile
	lookups *int
}

func (p lookupProfile) NetworkOperator(context.Context, func(context.Context, string) ([]byte, error)) (string, string, string) {
	*p.lookups++
	return "", "", ""
}
func (lookupProfile) NetworkNeeded(string, string) bool   { return false }
func (lookupProfile) NetworkNote(string, string)          {}
func (lookupProfile) NetworkStart(string, string) string  { return "" }
func (lookupProfile) NetworkReady(string, string, string) {}

// A failed operator lookup is not asked again at once on the same network,
// and is after a network change.
func TestFailedOperatorLookupIsKeptUntilNetworkChange(t *testing.T) {
	var lookups int
	evasion.Register(lookupProfile{lookups: &lookups})
	t.Cleanup(func() { evasion.Register(nil) })
	d := newTestDaemon(t)
	d.operator(context.Background())
	d.operator(context.Background())
	if lookups != 1 {
		t.Fatalf("lookups=%d, want 1", lookups)
	}
	d.forgetOperator()
	d.operator(context.Background())
	if lookups != 2 {
		t.Fatalf("lookups=%d after a network change, want 2", lookups)
	}
}
