package flowspec

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/apiutil"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	"google.golang.org/protobuf/types/known/anypb"
)

// ErrUnsupported is wrapped by ParsePath when a FlowSpec route uses a
// component or action this data plane cannot enforce.  Such routes are
// skipped (and logged) instead of being silently mis-enforced.
var ErrUnsupported = errors.New("unsupported flowspec component")

// ParseNLRI decodes only the match components of a path.  It is used for
// withdrawals and to identify a rule whose actions turned out to be
// unenforceable.
func ParseNLRI(p *api.Path) (Rule, error) {
	if p == nil || p.Nlri == nil {
		return Rule{}, fmt.Errorf("path has no NLRI")
	}
	family := familyFromPath(p)

	var nlri api.FlowSpecNLRI
	if err := p.Nlri.UnmarshalTo(&nlri); err != nil {
		return Rule{}, fmt.Errorf("unmarshal flowspec NLRI: %w", err)
	}
	comps, err := apiutil.UnmarshalFlowSpecRules(nlri.GetRules())
	if err != nil {
		return Rule{}, fmt.Errorf("decode flowspec NLRI: %w", err)
	}
	return FromComponents(comps, family)
}

// ParsePath converts a GoBGP path (best path table API representation) into a
// Rule.  It returns ErrUnsupported for valid FlowSpec features that the XDP
// data plane does not implement.
func ParsePath(p *api.Path) (Rule, error) {
	rule, err := ParseNLRI(p)
	if err != nil {
		return Rule{}, err
	}

	action, rate, burst, terminal, sample, err := actionsFromAttrs(p.GetPattrs())
	if err != nil {
		return Rule{}, err
	}
	rule.Action = action
	rule.RateBytes = rate
	rule.BurstBytes = burst
	rule.Terminal = terminal
	rule.Sample = sample

	if src := p.GetNeighborIp(); src != "" && net.ParseIP(src) != nil {
		rule.Source = src
	}
	return rule, nil
}

func familyFromPath(p *api.Path) Family {
	if f := p.GetFamily(); f != nil {
		switch f.GetAfi() {
		case api.Family_AFI_IP:
			return FamilyIPv4
		case api.Family_AFI_IP6:
			return FamilyIPv6
		}
	}
	return FamilyAny
}

// FromComponents builds a rule from decoded FlowSpec components.  family is
// the AFI of the route; prefix components must agree with it.
func FromComponents(comps []bgp.FlowSpecComponentInterface, family Family) (Rule, error) {
	r := Rule{Family: family}
	if len(comps) == 0 {
		return r, fmt.Errorf("%w: empty NLRI", ErrUnsupported)
	}

	seen := make(map[bgp.BGPFlowSpecType]bool)
	for _, c := range comps {
		typ := c.Type()
		if seen[typ] {
			return r, fmt.Errorf("duplicate %s component", typ)
		}
		seen[typ] = true

		switch v := c.(type) {
		case *bgp.FlowSpecDestinationPrefix:
			p, err := prefixFromV4(v.Prefix)
			if err != nil {
				return r, fmt.Errorf("destination prefix: %w", err)
			}
			r.DstPrefix = p
			if err := r.mergeFamily(FamilyIPv4); err != nil {
				return r, err
			}
		case *bgp.FlowSpecSourcePrefix:
			p, err := prefixFromV4(v.Prefix)
			if err != nil {
				return r, fmt.Errorf("source prefix: %w", err)
			}
			r.SrcPrefix = p
			if err := r.mergeFamily(FamilyIPv4); err != nil {
				return r, err
			}
		case *bgp.FlowSpecDestinationPrefix6:
			if v.Offset != 0 {
				return r, fmt.Errorf("%w: ipv6 prefix offset %d", ErrUnsupported, v.Offset)
			}
			p, err := prefixFromV6(v.Prefix)
			if err != nil {
				return r, fmt.Errorf("destination prefix: %w", err)
			}
			r.DstPrefix = p
			if err := r.mergeFamily(FamilyIPv6); err != nil {
				return r, err
			}
		case *bgp.FlowSpecSourcePrefix6:
			if v.Offset != 0 {
				return r, fmt.Errorf("%w: ipv6 prefix offset %d", ErrUnsupported, v.Offset)
			}
			p, err := prefixFromV6(v.Prefix)
			if err != nil {
				return r, fmt.Errorf("source prefix: %w", err)
			}
			r.SrcPrefix = p
			if err := r.mergeFamily(FamilyIPv6); err != nil {
				return r, err
			}
		case *bgp.FlowSpecComponent:
			if err := parseComponent(&r, v); err != nil {
				return r, err
			}
		default:
			return r, fmt.Errorf("%w: %s", ErrUnsupported, typ)
		}
	}
	return r, nil
}

func (r *Rule) mergeFamily(f Family) error {
	if r.Family == FamilyAny {
		r.Family = f
		return nil
	}
	if r.Family != f {
		return fmt.Errorf("mixed address families in NLRI (%s and %s)", r.Family, f)
	}
	return nil
}

func parseComponent(r *Rule, c *bgp.FlowSpecComponent) error {
	switch c.Type() {
	case bgp.FLOW_SPEC_TYPE_IP_PROTO:
		lo, hi, err := numericRange(c, 255, c.Type())
		if err != nil {
			return err
		}
		v := uint8(lo)
		if lo != hi {
			return fmt.Errorf("%w: protocol range %d-%d", ErrUnsupported, lo, hi)
		}
		r.Protocol = &v
	case bgp.FLOW_SPEC_TYPE_PORT:
		pr, err := portRange(c)
		if err != nil {
			return err
		}
		r.Port = &pr
	case bgp.FLOW_SPEC_TYPE_DST_PORT:
		pr, err := portRange(c)
		if err != nil {
			return err
		}
		r.DstPort = &pr
	case bgp.FLOW_SPEC_TYPE_SRC_PORT:
		pr, err := portRange(c)
		if err != nil {
			return err
		}
		r.SrcPort = &pr
	case bgp.FLOW_SPEC_TYPE_ICMP_TYPE:
		nr, err := numRange(c, 255, c.Type())
		if err != nil {
			return err
		}
		r.ICMPType = &nr
	case bgp.FLOW_SPEC_TYPE_ICMP_CODE:
		nr, err := numRange(c, 255, c.Type())
		if err != nil {
			return err
		}
		r.ICMPCode = &nr
	case bgp.FLOW_SPEC_TYPE_DSCP:
		nr, err := numRange(c, 63, c.Type())
		if err != nil {
			return err
		}
		r.DSCP = &nr
	case bgp.FLOW_SPEC_TYPE_TCP_FLAG:
		v, m, err := bitmask(c)
		if err != nil {
			return err
		}
		if m == 0 {
			return fmt.Errorf("%w: empty tcp-flags match", ErrUnsupported)
		}
		r.TCPFlags = &TCPFlags{Value: v, Mask: m}
	case bgp.FLOW_SPEC_TYPE_FRAGMENT:
		fm, err := fragmentMatch(c)
		if err != nil {
			return err
		}
		r.Fragments = fm
	default:
		return fmt.Errorf("%w: component type %s", ErrUnsupported, c.Type())
	}
	return nil
}

func prefixFromV4(p bgp.AddrPrefixInterface) (netip.Prefix, error) {
	ip, ok := p.(*bgp.IPAddrPrefix)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("unexpected prefix type %T", p)
	}
	a4 := ip.Prefix.To4()
	if a4 == nil {
		return netip.Prefix{}, fmt.Errorf("invalid IPv4 prefix %s", ip.Prefix)
	}
	if int(ip.Length) > 32 {
		return netip.Prefix{}, fmt.Errorf("invalid prefix length %d", ip.Length)
	}
	addr := netip.AddrFrom4([4]byte(a4))
	return netip.PrefixFrom(addr, int(ip.Length)).Masked(), nil
}

func prefixFromV6(p bgp.AddrPrefixInterface) (netip.Prefix, error) {
	ip, ok := p.(*bgp.IPv6AddrPrefix)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("unexpected prefix type %T", p)
	}
	a16 := ip.Prefix.To16()
	if a16 == nil {
		return netip.Prefix{}, fmt.Errorf("invalid IPv6 prefix %s", ip.Prefix)
	}
	if int(ip.Length) > 128 {
		return netip.Prefix{}, fmt.Errorf("invalid prefix length %d", ip.Length)
	}
	addr := netip.AddrFrom16([16]byte(a16))
	return netip.PrefixFrom(addr, int(ip.Length)).Masked(), nil
}

// numericRange folds the FlowSpec numeric operator list into a single
// inclusive [lo, hi] range.  The data plane only supports one range per
// component, so OR-ed value lists are rejected.
func numericRange(c *bgp.FlowSpecComponent, max uint64, typ bgp.BGPFlowSpecType) (uint64, uint64, error) {
	lo, hi := uint64(0), max
	for i, it := range c.Items {
		if i > 0 && it.Op&uint8(bgp.DEC_NUM_OP_AND) == 0 {
			return 0, 0, fmt.Errorf("%w: OR-ed %s values", ErrUnsupported, typ)
		}
		if it.Value > max {
			return 0, 0, fmt.Errorf("%s value %d out of range (max %d)", typ, it.Value, max)
		}
		var l, h uint64
		switch bgp.DECNumOp(it.Op & 0x07) {
		case bgp.DEC_NUM_OP_EQ:
			l, h = it.Value, it.Value
		case bgp.DEC_NUM_OP_GT:
			l, h = it.Value+1, max
		case bgp.DEC_NUM_OP_GT_EQ:
			l, h = it.Value, max
		case bgp.DEC_NUM_OP_LT:
			if it.Value == 0 {
				return 0, 0, fmt.Errorf("%w: empty %s range", ErrUnsupported, typ)
			}
			l, h = 0, it.Value-1
		case bgp.DEC_NUM_OP_LT_EQ:
			l, h = 0, it.Value
		case bgp.DEC_NUM_OP_NOT_EQ:
			return 0, 0, fmt.Errorf("%w: != operator on %s", ErrUnsupported, typ)
		case bgp.DEC_NUM_OP_TRUE, bgp.DEC_NUM_OP_FALSE:
			return 0, 0, fmt.Errorf("%w: true/false operator on %s", ErrUnsupported, typ)
		default:
			return 0, 0, fmt.Errorf("%w: operator 0x%02x on %s", ErrUnsupported, it.Op, typ)
		}
		if l > lo {
			lo = l
		}
		if h < hi {
			hi = h
		}
		if lo > hi {
			return 0, 0, fmt.Errorf("empty %s range", typ)
		}
	}
	if len(c.Items) == 0 {
		return 0, 0, fmt.Errorf("empty %s component", typ)
	}
	return lo, hi, nil
}

func numRange(c *bgp.FlowSpecComponent, max uint64, typ bgp.BGPFlowSpecType) (NumRange, error) {
	lo, hi, err := numericRange(c, max, typ)
	if err != nil {
		return NumRange{}, err
	}
	return NumRange{Min: uint8(lo), Max: uint8(hi)}, nil
}

func portRange(c *bgp.FlowSpecComponent) (PortRange, error) {
	lo, hi, err := numericRange(c, math.MaxUint16, c.Type())
	if err != nil {
		return PortRange{}, err
	}
	return PortRange{Min: uint16(lo), Max: uint16(hi)}, nil
}

// bitmask folds FlowSpec bitmask operands (TCP flags, fragment flags) into a
// (value, mask) pair.  Positive operands require the listed bits to be set,
// "!" operands require them to be clear; OR-ed operands are rejected.
func bitmask(c *bgp.FlowSpecComponent) (uint8, uint8, error) {
	var value, mask uint8
	for i, it := range c.Items {
		if i > 0 && it.Op&uint8(bgp.BITMASK_FLAG_OP_AND) == 0 {
			return 0, 0, fmt.Errorf("%w: OR-ed %s values", ErrUnsupported, c.Type())
		}
		if it.Value > 0xff {
			return 0, 0, fmt.Errorf("%s value 0x%x out of range", c.Type(), it.Value)
		}
		if it.Op&uint8(bgp.BITMASK_FLAG_OP_NOT) != 0 {
			if it.Op&uint8(bgp.BITMASK_FLAG_OP_MATCH) != 0 {
				return 0, 0, fmt.Errorf("%w: inconsistent tcp-flags operator 0x%02x", ErrUnsupported, it.Op)
			}
			mask |= uint8(it.Value)
			value &^= uint8(it.Value)
			continue
		}
		mask |= uint8(it.Value)
		value |= uint8(it.Value)
	}
	return value, mask, nil
}

func fragmentMatch(c *bgp.FlowSpecComponent) (*FragmentMatch, error) {
	var value, mask uint8
	for i, it := range c.Items {
		if i > 0 && it.Op&uint8(bgp.BITMASK_FLAG_OP_AND) == 0 {
			return nil, fmt.Errorf("%w: OR-ed fragment values", ErrUnsupported)
		}
		if it.Value > 0xff {
			return nil, fmt.Errorf("fragment value 0x%x out of range", it.Value)
		}
		bits := fragmentBits(uint8(it.Value))
		if it.Op&uint8(bgp.BITMASK_FLAG_OP_NOT) != 0 {
			if it.Op&uint8(bgp.BITMASK_FLAG_OP_MATCH) != 0 {
				return nil, fmt.Errorf("%w: inconsistent fragment operator 0x%02x", ErrUnsupported, it.Op)
			}
			mask |= bits
			value &^= bits
			continue
		}
		if bits == 0 {
			// "not-a-fragment": none of the fragmentation bits are set.
			mask |= FragIs | FragFirst | FragLast
			continue
		}
		mask |= bits
		value |= bits
	}
	if mask == 0 {
		return nil, fmt.Errorf("%w: empty fragment match", ErrUnsupported)
	}
	return &FragmentMatch{Value: value, Mask: mask}, nil
}

// fragmentBits maps GoBGP's FragmentFlag bit layout onto the data plane's.
func fragmentBits(v uint8) uint8 {
	var out uint8
	if v&uint8(bgp.FRAG_FLAG_IS) != 0 {
		out |= FragIs
	}
	if v&uint8(bgp.FRAG_FLAG_FIRST) != 0 {
		out |= FragFirst
	}
	if v&uint8(bgp.FRAG_FLAG_LAST) != 0 {
		out |= FragLast
	}
	if v&uint8(bgp.FRAG_FLAG_DONT) != 0 {
		out |= FragDont
	}
	return out
}

// actionsFromAttrs extracts FlowSpec actions from extended communities.
func actionsFromAttrs(attrs []*anypb.Any) (Action, uint32, uint32, bool, bool, error) {
	action := ActionPass
	var rate, burst uint32
	var terminal, sample bool

	for _, an := range attrs {
		attr, err := apiutil.UnmarshalAttribute(an)
		if err != nil {
			return action, 0, 0, false, false, fmt.Errorf("unmarshal attribute: %w", err)
		}
		comms, ok := attr.(*bgp.PathAttributeExtendedCommunities)
		if !ok {
			continue
		}
		for _, ec := range comms.Value {
			_, sub := ec.GetTypes()
			switch e := ec.(type) {
			case *bgp.TrafficRateExtended:
				if e.Rate <= 0 {
					action = ActionDrop
					continue
				}
				action = ActionPolice
				rate = uint32(math.Min(float64(e.Rate), float64(math.MaxUint32)))
				burst = defaultBurst(rate)
			case *bgp.TrafficActionExtended:
				terminal = terminal || e.Terminal
				sample = sample || e.Sample
			default:
				if sub == bgp.EC_SUBTYPE_FLOWSPEC_REDIRECT ||
					sub == bgp.EC_SUBTYPE_FLOWSPEC_REDIRECT_IP6 {
					return action, 0, 0, false, false,
						fmt.Errorf("%w: redirect extended community", ErrUnsupported)
				}
			}
		}
	}
	return action, rate, burst, terminal, sample, nil
}

// defaultBurst picks a token bucket depth of 100ms worth of traffic, with a
// floor of 64 KiB so that small rates still allow bursts.
func defaultBurst(rate uint32) uint32 {
	b := rate / 10
	if b < 64*1024 {
		b = 64 * 1024
	}
	return b
}
