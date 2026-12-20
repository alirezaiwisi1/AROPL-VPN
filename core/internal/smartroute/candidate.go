// Package smartroute chooses which candidate carries the traffic: one
// transport plus one technique. It keeps what the device learned per
// network, probes the candidates with a real request, and moves to the next
// one when the current one dies (see docs/smart-route/SPEC.md).
//
// The package decides only. It starts no engine and opens no socket: the
// service gives it the candidates' results and applies the choice.
package smartroute

// Technique is what a candidate does to get past a filter, on top of its
// transport.
const (
	TechniqueNone      = "none"
	TechniqueDecoy     = "decoy"      // SNI spoof (internal/tlsdecoy)
	TechniqueSplit     = "split"      // a ClientHello sent in two parts (hellosplit)
	TechniqueFragment  = "fragment"   // WARP MASQUE --fragment
	TechniqueMasqueSNI = "masque-sni" // WARP MASQUE --masque-sni
	TechniqueGool      = "gool"       // WARP inside WARP
)

// Transport names, as proxy.transport and the WARP ladder name them.
const (
	TransportH2          = "h2"
	TransportH1          = "h1"
	TransportH3          = "h3"
	TransportWarpMasque  = "warp-masque"
	TransportWarpGool    = "warp-gool"
	TransportWarpMozilla = "warp-mozilla"
	TransportWarpWG      = "warp-wg"
	TransportWarpWGMoz   = "warp-wg-mozilla"
)

// Candidate is one transport plus one technique.
type Candidate struct {
	ID        string            `json:"id"`
	Transport string            `json:"transport"`
	Technique string            `json:"technique"`
	Params    map[string]string `json:"params,omitempty"`
	// UDP is set when the path carries UDP to any port (WARP does, Mozilla
	// carries UDP only to its own ports).
	UDP bool `json:"udp"`
	// Cost is 0 for a cheap path, 1 for one handshake per tunnel, 2 for an
	// engine start.
	Cost int `json:"cost"`
}

// Decoy reports whether the candidate sends a fake ClientHello first.
func (c Candidate) Decoy() bool { return c.Technique == TechniqueDecoy }

// all is every candidate the ladder may name. The order here means nothing;
// the ladders and the memory order them.
var all = []Candidate{
	{ID: "mozilla-h2", Transport: TransportH2, Technique: TechniqueNone},
	{ID: "mozilla-h2-decoy", Transport: TransportH2, Technique: TechniqueDecoy},
	{ID: "mozilla-h1", Transport: TransportH1, Technique: TechniqueNone},
	{ID: "mozilla-h1-decoy", Transport: TransportH1, Technique: TechniqueDecoy},
	{ID: "mozilla-h2-split", Transport: TransportH2, Technique: TechniqueSplit},
	{ID: "warp-masque-h2", Transport: TransportWarpMasque, Technique: TechniqueNone, UDP: true, Cost: 2},
	{ID: "warp-masque-h2-frag", Transport: TransportWarpMasque, Technique: TechniqueFragment, UDP: true, Cost: 2},
	{ID: "warp-masque-h2-sni", Transport: TransportWarpMasque, Technique: TechniqueMasqueSNI, UDP: true, Cost: 2},
	{ID: "warp-gool", Transport: TransportWarpGool, Technique: TechniqueGool, UDP: true, Cost: 2},
	{ID: "warp-through-mozilla", Transport: TransportWarpMozilla, Technique: TechniqueNone, UDP: true, Cost: 2},
	// Classic WireGuard straight to WARP, and Mozilla's HTTP/2 inside a
	// WireGuard-carried WARP; both carry UDP (SPEC §12).
	{ID: "warp-wg", Transport: TransportWarpWG, Technique: TechniqueNone, UDP: true, Cost: 2},
	{ID: "warp-wg-mozilla", Transport: TransportWarpWGMoz, Technique: TechniqueNone, UDP: true, Cost: 2},
}

// byID is all, indexed.
var byID = func() map[string]Candidate {
	m := make(map[string]Candidate, len(all))
	for _, c := range all {
		m[c.ID] = c
	}
	return m
}()

// ByID returns the candidate with this ID.
func ByID(id string) (Candidate, bool) {
	c, ok := byID[id]
	return c, ok
}

// HTTPTransports maps Mozilla candidates to the transports to try, first
// first, without repeats. A WARP candidate adds nothing: WARP is not a
// proxy.transport.
func HTTPTransports(cands []Candidate) []string {
	var out []string
	seen := map[string]bool{}
	for _, c := range cands {
		switch c.Transport {
		case TransportH2, TransportH1, TransportH3:
		default:
			continue
		}
		if !seen[c.Transport] {
			seen[c.Transport] = true
			out = append(out, c.Transport)
		}
	}
	return out
}

// TransportName is the transport as the UI line says it.
func (c Candidate) TransportName() string {
	switch c.Transport {
	case TransportH2:
		return "HTTP/2"
	case TransportH1:
		return "HTTP/1.1"
	case TransportH3:
		return "HTTP/3"
	case TransportWarpMasque:
		return "WARP MASQUE"
	case TransportWarpGool:
		return "WARP-in-WARP"
	case TransportWarpMozilla:
		return "WARP through Mozilla"
	case TransportWarpWG:
		return "WARP WireGuard"
	case TransportWarpWGMoz:
		return "Mozilla over WARP WireGuard"
	}
	return c.Transport
}

// WarpWG reports whether the candidate needs the WARP engine with
// WireGuard (--wg): a direct WARP WireGuard tunnel, or Mozilla carried
// inside one.
func (c Candidate) WarpWG() bool {
	return c.Transport == TransportWarpWG || c.Transport == TransportWarpWGMoz
}

// TechniqueName is the technique as the UI line says it.
func (c Candidate) TechniqueName() string {
	switch c.Technique {
	case TechniqueDecoy:
		return "SNI spoof"
	case TechniqueSplit:
		return "Hello split"
	case TechniqueFragment:
		return "fragment"
	case TechniqueMasqueSNI:
		return "MASQUE SNI"
	case TechniqueGool:
		return "gool"
	}
	return ""
}

// SameTechniques reports whether the candidates share technique and
// transport: one is another's plain form.
func SamePath(a, b Candidate) bool {
	return a.Transport == b.Transport && a.Technique == b.Technique
}
