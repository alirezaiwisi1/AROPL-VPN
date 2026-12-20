package smartroute

import "errors"

// ErrNoUDPPath is the refusal of a call when no candidate carries UDP to its
// port (docs/smart-route/SPEC.md §6.2).
var ErrNoUDPPath = errors.New("refused_no_udp_path")

// udpOrder is the order a call's candidate is picked in when the memory has
// none: WARP WireGuard first (a direct UDP tunnel), then WARP through
// Mozilla, WARP MASQUE, and gool.
var udpOrder = []string{
	"warp-wg",
	"warp-wg-mozilla",
	"warp-through-mozilla",
	"warp-masque-h2",
	"warp-masque-h2-frag",
	"warp-masque-h2-sni",
	"warp-gool",
}

// ChooseFor selects the candidate for one client flow: the TCP winner for a
// TCP flow, a UDP-capable candidate for a call (warp-wg included, so a call
// never reaches refused_no_udp_path while Irancell's WireGuard is in the
// ladder). The choice is remembered separately, so calls do not re-probe
// and do not move the TCP winner.
func (s *Supervisor) ChooseFor(key string, call bool) (Candidate, error) {
	if !call {
		return s.Choose(key)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled {
		return Candidate{}, ErrDisabled
	}
	now := s.clock.Now()
	// The TCP winner, when it carries UDP, is the call's candidate too.
	if c, ok := s.mem.Winner(key, now); ok && c.UDP {
		s.mem.SetWinnerUDP(key, c.ID, now)
		return c, nil
	}
	if c, ok := s.mem.WinnerUDP(key, now); ok && c.UDP {
		return c, nil
	}
	inLadder := map[string]bool{}
	for _, c := range Ladder(key) {
		inLadder[c.ID] = true
	}
	for _, id := range udpOrder {
		if !inLadder[id] {
			continue
		}
		c, ok := ByID(id)
		if !ok || !c.UDP {
			continue
		}
		s.mem.SetWinnerUDP(key, c.ID, now)
		s.saveLocked(now)
		return c, nil
	}
	return Candidate{}, ErrNoUDPPath
}

// CallCandidate uses a flow's latency to tell a call from a plain UDP flow:
// a call is UDP to a port Mozilla does not carry. The service answers that
// question already (VPNUDPPorts); this is the memory side only.
func (s *Supervisor) CallWinner(key string) (Candidate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.mem.WinnerUDP(key, s.clock.Now())
	return c, ok
}
