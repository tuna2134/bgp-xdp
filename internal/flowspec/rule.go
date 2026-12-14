// Package flowspec models the subset of RFC 8955/8956 BGP FlowSpec that the
// XDP data plane can enforce and converts GoBGP paths into that model.
package flowspec

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Family is the IP family a FlowSpec rule applies to.
type Family uint8

const (
	// FamilyAny matches both IPv4 and IPv6 (no prefix component present and
	// the route family could not be determined).
	FamilyAny Family = 0
	// FamilyIPv4 restricts the rule to IPv4 packets.
	FamilyIPv4 Family = 4
	// FamilyIPv6 restricts the rule to IPv6 packets.
	FamilyIPv6 Family = 6
)

func (f Family) String() string {
	switch f {
	case FamilyIPv4:
		return "ipv4"
	case FamilyIPv6:
		return "ipv6"
	default:
		return "any"
	}
}

// Action is the enforcement decision attached to a FlowSpec NLRI.
type Action uint8

const (
	// ActionPass lets matching packets through.
	ActionPass Action = iota
	// ActionDrop drops matching packets (traffic-rate 0).
	ActionDrop
	// ActionPolice rate-limits matching packets (traffic-rate > 0).
	ActionPolice
)

func (a Action) String() string {
	switch a {
	case ActionDrop:
		return "drop"
	case ActionPolice:
		return "police"
	default:
		return "pass"
	}
}

// PortRange is an inclusive L4 port range.
type PortRange struct {
	Min uint16
	Max uint16
}

func (p PortRange) String() string {
	if p.Min == p.Max {
		return fmt.Sprintf("%d", p.Min)
	}
	return fmt.Sprintf("%d-%d", p.Min, p.Max)
}

// NumRange is an inclusive range for 8-bit FlowSpec numeric components
// (ICMP type/code, DSCP).
type NumRange struct {
	Min uint8
	Max uint8
}

func (r NumRange) String() string {
	if r.Min == r.Max {
		return fmt.Sprintf("%d", r.Min)
	}
	return fmt.Sprintf("%d-%d", r.Min, r.Max)
}

// TCPFlags is a bitmask match against the TCP flags byte.
type TCPFlags struct {
	// Value holds the bits that must be set.
	Value uint8
	// Mask selects the bits the rule looks at.
	Mask uint8
}

// Fragment flag bits, mirrored by the data plane.
const (
	FragIs    uint8 = 1 << 0
	FragFirst uint8 = 1 << 1
	FragLast  uint8 = 1 << 2
	FragDont  uint8 = 1 << 3
)

// FragmentMatch is a bitmask match against the IP fragmentation flags.
type FragmentMatch struct {
	Value uint8
	Mask  uint8
}

// Rule is a single FlowSpec NLRI together with its enforced action.
type Rule struct {
	Family     Family
	DstPrefix  netip.Prefix
	SrcPrefix  netip.Prefix
	Protocol   *uint8
	DstPort    *PortRange
	SrcPort    *PortRange
	Port       *PortRange
	ICMPType   *NumRange
	ICMPCode   *NumRange
	DSCP       *NumRange
	TCPFlags   *TCPFlags
	Fragments  *FragmentMatch
	Action     Action
	RateBytes  uint32 // ActionPolice: bytes per second
	BurstBytes uint32 // ActionPolice: token bucket depth
	Terminal   bool   // traffic-action terminal bit
	Sample     bool   // traffic-action sample bit
	Source     string // neighbor address or "local"
}

// HasDstPrefix reports whether the rule matches on the destination prefix.
func (r Rule) HasDstPrefix() bool { return r.DstPrefix.IsValid() }

// HasSrcPrefix reports whether the rule matches on the source prefix.
func (r Rule) HasSrcPrefix() bool { return r.SrcPrefix.IsValid() }

// Key is the canonical identity of the FlowSpec NLRI (match components only,
// actions excluded). Two paths that carry the same NLRI share a key.
func (r Rule) Key() string {
	var b strings.Builder
	fmt.Fprintf(&b, "family=%s", r.Family)
	if r.HasDstPrefix() {
		fmt.Fprintf(&b, ";dst=%s", r.DstPrefix.Masked())
	}
	if r.HasSrcPrefix() {
		fmt.Fprintf(&b, ";src=%s", r.SrcPrefix.Masked())
	}
	if r.Protocol != nil {
		fmt.Fprintf(&b, ";proto=%d", *r.Protocol)
	}
	if r.Port != nil {
		fmt.Fprintf(&b, ";port=%s", *r.Port)
	}
	if r.DstPort != nil {
		fmt.Fprintf(&b, ";dport=%s", *r.DstPort)
	}
	if r.SrcPort != nil {
		fmt.Fprintf(&b, ";sport=%s", *r.SrcPort)
	}
	if r.ICMPType != nil {
		fmt.Fprintf(&b, ";icmp-type=%s", *r.ICMPType)
	}
	if r.ICMPCode != nil {
		fmt.Fprintf(&b, ";icmp-code=%s", *r.ICMPCode)
	}
	if r.DSCP != nil {
		fmt.Fprintf(&b, ";dscp=%s", *r.DSCP)
	}
	if r.TCPFlags != nil {
		fmt.Fprintf(&b, ";tcp-flags=0x%02x/0x%02x", r.TCPFlags.Value, r.TCPFlags.Mask)
	}
	if r.Fragments != nil {
		fmt.Fprintf(&b, ";frag=0x%02x/0x%02x", r.Fragments.Value, r.Fragments.Mask)
	}
	return b.String()
}

// String renders a rule for logs and the stats endpoint.
func (r Rule) String() string {
	s := strings.TrimPrefix(r.Key(), "family=")
	return fmt.Sprintf("%s -> %s", s, r.Action)
}

// Specificity orders rules most-specific-first: longer destination prefixes
// first, then longer source prefixes, then lexicographic key order so the
// result is deterministic.
func Less(a, b Rule) bool {
	if a.DstPrefix.Bits() != b.DstPrefix.Bits() {
		return a.DstPrefix.Bits() > b.DstPrefix.Bits()
	}
	if a.SrcPrefix.Bits() != b.SrcPrefix.Bits() {
		return a.SrcPrefix.Bits() > b.SrcPrefix.Bits()
	}
	if a.Family != b.Family {
		return a.Family < b.Family
	}
	return a.Key() < b.Key()
}

// Equal reports whether two rules are identical, including actions.  Pointer
// fields are compared by value so re-parsing the same path compares equal.
func (r Rule) Equal(o Rule) bool {
	eqPtr := func(a, b *PortRange) bool {
		if a == nil || b == nil {
			return a == nil && b == nil
		}
		return *a == *b
	}
	eqNum := func(a, b *NumRange) bool {
		if a == nil || b == nil {
			return a == nil && b == nil
		}
		return *a == *b
	}
	eqProto := func(a, b *uint8) bool {
		if a == nil || b == nil {
			return a == nil && b == nil
		}
		return *a == *b
	}
	return r.Family == o.Family &&
		r.HasDstPrefix() == o.HasDstPrefix() && r.DstPrefix == o.DstPrefix &&
		r.HasSrcPrefix() == o.HasSrcPrefix() && r.SrcPrefix == o.SrcPrefix &&
		eqProto(r.Protocol, o.Protocol) &&
		eqPtr(r.Port, o.Port) && eqPtr(r.DstPort, o.DstPort) && eqPtr(r.SrcPort, o.SrcPort) &&
		eqNum(r.ICMPType, o.ICMPType) && eqNum(r.ICMPCode, o.ICMPCode) && eqNum(r.DSCP, o.DSCP) &&
		equalTCP(r.TCPFlags, o.TCPFlags) && equalFrag(r.Fragments, o.Fragments) &&
		r.Action == o.Action && r.RateBytes == o.RateBytes && r.BurstBytes == o.BurstBytes &&
		r.Terminal == o.Terminal && r.Sample == o.Sample && r.Source == o.Source
}

func equalTCP(a, b *TCPFlags) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func equalFrag(a, b *FragmentMatch) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// Sort orders rules by specificity.
func Sort(rules []Rule) {
	sort.SliceStable(rules, func(i, j int) bool { return Less(rules[i], rules[j]) })
}
