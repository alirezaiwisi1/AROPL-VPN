// Copyright (c) 2026 parsa222 and the PattNG contributors.
// Ported from patterniha/xray-core transport/internet/decoy (MPL-2.0),
// commit 5db20fafccfbe98c9209d330e64dbdefe3983c35; see LICENSE-MPL-2.0.

package tlsdecoy

import (
	"strconv"
	"testing"
	"time"
)

func TestTTLOfAMeasuredHop(t *testing.T) {
	now := time.Now()
	c := newTTLCache()
	c.now = func() time.Time { return now }
	measures := 0
	calls := 0
	measure := func() int { calls++; return 10 }
	measureFn := func() int { measures++; return measure() }
	if got := c.decoyTTL("192.0.2.7>203.0.113.9:443", measureFn); got != 8 {
		t.Fatalf("the TTL is %d, want the hop less the margin (8)", got)
	}
	// A second connection of the same path uses the measurement.
	if got := c.decoyTTL("192.0.2.7>203.0.113.9:443", measureFn); got != 8 {
		t.Fatalf("the second TTL is %d, want 8", got)
	}
	if measures != 1 || calls != 1 {
		t.Fatalf("the path was measured %d times, want once", measures)
	}
}

// A decoy that reaches the server lowers the TTL by one; the second failure in a
// row takes that back and makes the path measured again after ttlRetry.
func TestReachLowersAndFailuresRaiseTheTTL(t *testing.T) {
	now := time.Now()
	c := newTTLCache()
	c.now = func() time.Time { return now }
	measures := 0
	measureFn := func() int { measures++; return 10 }
	key := "192.0.2.7>203.0.113.9:443"
	if got := c.decoyTTL(key, measureFn); got != 8 {
		t.Fatalf("the TTL is %d, want 8", got)
	}
	c.reached(key, 8)
	if got := c.settled(key).ttl(); got != 7 {
		t.Fatalf("after a reach the TTL is %d, want 7", got)
	}
	// One failure changes nothing; the second takes the margin back.
	c.failed(key, 7)
	if got := c.settled(key).ttl(); got != 7 {
		t.Fatalf("after one failure the TTL is %d, want 7", got)
	}
	c.failed(key, 7)
	if got := c.settled(key).ttl(); got != 8 {
		t.Fatalf("after two failures the TTL is %d, want 8", got)
	}
	// Before ttlRetry the entry stands.
	if got := c.decoyTTL(key, measureFn); got != 8 || measures != 1 {
		t.Fatalf("the TTL is %d after %d measurements, want 8 after 1", got, measures)
	}
	now = now.Add(ttlRetry + time.Second)
	if got := c.decoyTTL(key, measureFn); got != 8 || measures != 2 {
		t.Fatalf("the TTL is %d after %d measurements; the path must be measured again", got, measures)
	}
}

// A server nearer than ttlNearest gets no TTL: a decoy cannot be dropped there.
func TestANearServerGetsNoTTL(t *testing.T) {
	c := newTTLCache()
	for _, hop := range []int{0, 1, 3} {
		key := "192.0.2.7>" + strconv.Itoa(hop) + ":443"
		if got := c.decoyTTL(key, func() int { return hop }); got != 0 {
			t.Fatalf("hop %d gave the TTL %d, want none", hop, got)
		}
	}
	if got := c.decoyTTL("192.0.2.7>5:443", func() int { return 5 }); got != 3 {
		t.Fatalf("hop 5 gave the TTL %d, want 3", got)
	}
}

func TestNoTTLLogIsOncePerCachedServer(t *testing.T) {
	c := newTTLCache()
	key := "192.0.2.7>203.0.113.9:443"
	c.decoyTTL(key, func() int { return 0 })
	if !c.markNoTTLLogged(key) {
		t.Fatal("the first no-TTL log was suppressed")
	}
	if c.markNoTTLLogged(key) {
		t.Fatal("the no-TTL log was allowed more than once for the cached server")
	}
}

// A second server of a network the cache knows starts from that hop.
func TestANeighbourSavesTheProbe(t *testing.T) {
	c := newTTLCache()
	c.decoyTTL("192.0.2.7>203.0.113.9:443", func() int { return 12 })
	measures := 0
	if got := c.decoyTTL("192.0.2.7>203.0.113.20:443", func() int { measures++; return 12 }); got != 10 {
		t.Fatalf("the neighbour's TTL is %d, want 10", got)
	}
	if measures != 0 {
		t.Fatalf("the neighbour's server was probed %d times, want none", measures)
	}
}

func TestNetworkFailureCooldownExpiresAndIsIsolated(t *testing.T) {
	now := time.Now()
	c := newTTLCache()
	c.now = func() time.Time { return now }
	key := "192.0.2.7>203.0.113.9:443"
	c.decoyTTL(key, func() int { return 12 })
	for range networkFailLimit {
		c.failed(key, c.settled(key).ttl())
	}
	if blocked, resumed := c.networkBlocked("192.0.2.7"); !blocked || resumed {
		t.Fatalf("failed network state = blocked %t, resumed %t", blocked, resumed)
	}
	if blocked, _ := c.networkBlocked("192.0.2.8"); blocked {
		t.Fatal("a different local IP inherited the cooldown")
	}
	now = now.Add(networkPause)
	if blocked, resumed := c.networkBlocked("192.0.2.7"); blocked || !resumed {
		t.Fatalf("expired network state = blocked %t, resumed %t", blocked, resumed)
	}
	if blocked, resumed := c.networkBlocked("192.0.2.7"); blocked || resumed {
		t.Fatalf("cooldown recovery was reported more than once: blocked %t, resumed %t", blocked, resumed)
	}
}

func TestWorkedResetsNetworkFailureStreak(t *testing.T) {
	c := newTTLCache()
	key := "192.0.2.7>203.0.113.9:443"
	c.decoyTTL(key, func() int { return 12 })
	fail := func() { c.failed(key, c.settled(key).ttl()) }
	fail()
	fail()
	c.worked(key)
	fail()
	if blocked, _ := c.networkBlocked("192.0.2.7"); blocked {
		t.Fatal("one failure after worked() completed the previous streak")
	}
	fail()
	fail()
	if blocked, _ := c.networkBlocked("192.0.2.7"); !blocked {
		t.Fatal("three failures after worked() did not start the cooldown")
	}
}

func TestNetOfGroupsOneSubnet(t *testing.T) {
	for key, want := range map[string]string{
		"192.0.2.7>203.0.113.9:443":   "192.0.2.7>203.0.113.0",
		"192.0.2.7>203.0.113.9:8443":  "192.0.2.7>203.0.113.0",
		"192.0.2.7>[2001:db8::1]:443": "192.0.2.7>2001:db8::",
		"garbage":                     "",
		"192.0.2.7>not-an-address:44": "",
	} {
		if got := netOf(key); got != want {
			t.Errorf("netOf(%q) = %q, want %q", key, got, want)
		}
	}
}
