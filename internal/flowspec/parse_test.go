package flowspec

import (
	"errors"
	"net/netip"
	"testing"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/apiutil"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	"google.golang.org/protobuf/types/known/anypb"
)

func numOp(op bgp.DECNumOp) uint8 { return uint8(op) }

func component(t bgp.BGPFlowSpecType, ops ...uint8) *bgp.FlowSpecComponent {
	items := make([]*bgp.FlowSpecComponentItem, 0, len(ops))
	for i, op := range ops {
		value := uint64(0)
		switch i {
		case 0:
			value = 80
		}
		items = append(items, bgp.NewFlowSpecComponentItem(op, value))
	}
	return bgp.NewFlowSpecComponent(t, items)
}

func nlrAny(t *testing.T, nlri bgp.AddrPrefixInterface) *anypb.Any {
	t.Helper()
	a, err := apiutil.MarshalNLRI(nlri)
	if err != nil {
		t.Fatalf("marshal NLRI: %v", err)
	}
	return a
}

func pathWith(t *testing.T, nlri bgp.AddrPrefixInterface, fam *api.Family, attrs ...bgp.ExtendedCommunityInterface) *api.Path {
	t.Helper()
	p := &api.Path{Nlri: nlrAny(t, nlri), Family: fam}
	if len(attrs) > 0 {
		ec, err := apiutil.NewExtendedCommunitiesAttributeFromNative(
			bgp.NewPathAttributeExtendedCommunities(attrs))
		if err != nil {
			t.Fatalf("marshal extended communities: %v", err)
		}
		an, err := anypb.New(ec)
		if err != nil {
			t.Fatalf("pack extended communities: %v", err)
		}
		p.Pattrs = []*anypb.Any{an}
	}
	return p
}

func fsFamily(afi api.Family_Afi) *api.Family {
	return &api.Family{Afi: afi, Safi: api.Family_SAFI_FLOW_SPEC_UNICAST}
}

func TestParseIPv4Drop(t *testing.T) {
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecDestinationPrefix(bgp.NewIPAddrPrefix(24, "10.0.0.0")),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_IP_PROTO,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_EQ), 6)}),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_DST_PORT,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_EQ), 80)}),
	}
	p := pathWith(t, bgp.NewFlowSpecIPv4Unicast(comps), fsFamily(api.Family_AFI_IP),
		bgp.NewTrafficRateExtended(65000, 0))

	r, err := ParsePath(p)
	if err != nil {
		t.Fatalf("ParsePath: %v", err)
	}
	if r.Family != FamilyIPv4 {
		t.Errorf("family = %v, want ipv4", r.Family)
	}
	if got := r.DstPrefix.String(); got != "10.0.0.0/24" {
		t.Errorf("dst = %s, want 10.0.0.0/24", got)
	}
	if r.Protocol == nil || *r.Protocol != 6 {
		t.Errorf("protocol = %v, want 6", r.Protocol)
	}
	if r.DstPort == nil || *r.DstPort != (PortRange{80, 80}) {
		t.Errorf("dst port = %v, want 80", r.DstPort)
	}
	if r.Action != ActionDrop {
		t.Errorf("action = %v, want drop", r.Action)
	}
}

func TestParsePortRangeAndPolice(t *testing.T) {
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecDestinationPrefix(bgp.NewIPAddrPrefix(32, "192.0.2.1")),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_PORT, []*bgp.FlowSpecComponentItem{
			bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_GT_EQ), 1024),
			bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_AND)|numOp(bgp.DEC_NUM_OP_LT_EQ), 2048),
		}),
	}
	p := pathWith(t, bgp.NewFlowSpecIPv4Unicast(comps), fsFamily(api.Family_AFI_IP),
		bgp.NewTrafficRateExtended(65000, 1_000_000))

	r, err := ParsePath(p)
	if err != nil {
		t.Fatalf("ParsePath: %v", err)
	}
	if r.Port == nil || *r.Port != (PortRange{1024, 2048}) {
		t.Fatalf("port = %v, want 1024-2048", r.Port)
	}
	if r.Action != ActionPolice {
		t.Fatalf("action = %v, want police", r.Action)
	}
	if r.RateBytes != 1_000_000 {
		t.Errorf("rate = %d, want 1000000", r.RateBytes)
	}
	if r.BurstBytes != 100_000 {
		t.Errorf("burst = %d, want 100000", r.BurstBytes)
	}
}

func TestParseICMPAndFlags(t *testing.T) {
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecDestinationPrefix(bgp.NewIPAddrPrefix(16, "198.18.0.0")),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_ICMP_TYPE,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_EQ), 8)}),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_ICMP_CODE,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_EQ), 0)}),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_TCP_FLAG, []*bgp.FlowSpecComponentItem{
			bgp.NewFlowSpecComponentItem(uint8(bgp.BITMASK_FLAG_OP_MATCH), 0x02),                              // SYN set
			bgp.NewFlowSpecComponentItem(uint8(bgp.BITMASK_FLAG_OP_AND)|uint8(bgp.BITMASK_FLAG_OP_NOT), 0x10), // ACK clear
		}),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_FRAGMENT,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(uint8(bgp.BITMASK_FLAG_OP_MATCH), uint64(bgp.FRAG_FLAG_IS))}),
	}
	p := pathWith(t, bgp.NewFlowSpecIPv4Unicast(comps), fsFamily(api.Family_AFI_IP))
	r, err := ParsePath(p)
	if err != nil {
		t.Fatalf("ParsePath: %v", err)
	}
	if r.ICMPType == nil || *r.ICMPType != (NumRange{8, 8}) {
		t.Errorf("icmp type = %v, want 8", r.ICMPType)
	}
	if r.ICMPCode == nil || *r.ICMPCode != (NumRange{0, 0}) {
		t.Errorf("icmp code = %v, want 0", r.ICMPCode)
	}
	if r.TCPFlags == nil {
		t.Fatal("tcp flags not parsed")
	}
	if r.TCPFlags.Mask != 0x12 || r.TCPFlags.Value != 0x02 {
		t.Errorf("tcp flags = %#x/%#x, want 0x2/0x12", r.TCPFlags.Value, r.TCPFlags.Mask)
	}
	if r.Fragments == nil || r.Fragments.Mask != FragIs || r.Fragments.Value != FragIs {
		t.Errorf("fragments = %+v, want is-fragment", r.Fragments)
	}
}

func TestParseIPv6(t *testing.T) {
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecDestinationPrefix6(bgp.NewIPv6AddrPrefix(64, "2001:db8:1::"), 0),
		bgp.NewFlowSpecSourcePrefix6(bgp.NewIPv6AddrPrefix(48, "2001:db8:2::"), 0),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_IP_PROTO,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_EQ), 17)}),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_SRC_PORT,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_EQ), 53)}),
	}
	p := pathWith(t, bgp.NewFlowSpecIPv6Unicast(comps), fsFamily(api.Family_AFI_IP6),
		bgp.NewTrafficRateExtended(65000, 0))

	r, err := ParsePath(p)
	if err != nil {
		t.Fatalf("ParsePath: %v", err)
	}
	if r.Family != FamilyIPv6 {
		t.Errorf("family = %v, want ipv6", r.Family)
	}
	if got := r.DstPrefix.String(); got != "2001:db8:1::/64" {
		t.Errorf("dst = %s", got)
	}
	if got := r.SrcPrefix.String(); got != "2001:db8:2::/48" {
		t.Errorf("src = %s", got)
	}
	if r.SrcPort == nil || *r.SrcPort != (PortRange{53, 53}) {
		t.Errorf("src port = %v", r.SrcPort)
	}
}

func TestParseIPv6OffsetRejected(t *testing.T) {
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecDestinationPrefix6(bgp.NewIPv6AddrPrefix(64, "2001:db8::"), 16),
	}
	p := pathWith(t, bgp.NewFlowSpecIPv6Unicast(comps), fsFamily(api.Family_AFI_IP6))
	if _, err := ParsePath(p); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v, want ErrUnsupported", err)
	}
}

func TestParseUnsupportedComponent(t *testing.T) {
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecDestinationPrefix(bgp.NewIPAddrPrefix(24, "10.1.0.0")),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_PKT_LEN,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_EQ), 1500)}),
	}
	p := pathWith(t, bgp.NewFlowSpecIPv4Unicast(comps), fsFamily(api.Family_AFI_IP))
	if _, err := ParsePath(p); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("err = %v, want ErrUnsupported", err)
	}
}

func TestWithdrawKeepsKey(t *testing.T) {
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecDestinationPrefix(bgp.NewIPAddrPrefix(24, "10.0.0.0")),
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_IP_PROTO,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_EQ), 6)}),
	}
	add := pathWith(t, bgp.NewFlowSpecIPv4Unicast(comps), fsFamily(api.Family_AFI_IP),
		bgp.NewTrafficRateExtended(0, 0))
	withdraw := pathWith(t, bgp.NewFlowSpecIPv4Unicast(comps), fsFamily(api.Family_AFI_IP))
	withdraw.IsWithdraw = true

	a, err := ParsePath(add)
	if err != nil {
		t.Fatalf("parse add: %v", err)
	}
	w, err := ParsePath(withdraw)
	if err != nil {
		t.Fatalf("parse withdraw: %v", err)
	}
	if a.Key() != w.Key() {
		t.Fatalf("keys differ: %q vs %q", a.Key(), w.Key())
	}
	if w.Action != ActionPass {
		t.Errorf("withdraw action = %v, want pass", w.Action)
	}
}

func TestSortSpecificity(t *testing.T) {
	rules := []Rule{
		{Family: FamilyIPv4, DstPrefix: netip.MustParsePrefix("10.0.0.0/8")},
		{Family: FamilyIPv4, DstPrefix: netip.MustParsePrefix("10.1.0.0/16")},
		{Family: FamilyIPv4, DstPrefix: netip.MustParsePrefix("10.1.2.3/32")},
	}
	Sort(rules)
	want := []string{"10.1.2.3/32", "10.1.0.0/16", "10.0.0.0/8"}
	for i, w := range want {
		if got := rules[i].DstPrefix.String(); got != w {
			t.Fatalf("rules[%d] = %s, want %s", i, got, w)
		}
	}
}

func TestKeyIsFamilyScoped(t *testing.T) {
	v4 := Rule{Family: FamilyIPv4, DstPrefix: netip.MustParsePrefix("10.0.0.0/24")}
	v6 := Rule{Family: FamilyIPv6, DstPrefix: netip.MustParsePrefix("2001:db8::/64")}
	if v4.Key() == v6.Key() {
		t.Fatalf("keys collide: %q", v4.Key())
	}
}

func TestMixedFamiliesRejected(t *testing.T) {
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecDestinationPrefix(bgp.NewIPAddrPrefix(24, "10.0.0.0")),
		bgp.NewFlowSpecSourcePrefix6(bgp.NewIPv6AddrPrefix(48, "2001:db8::"), 0),
	}
	if _, err := FromComponents(comps, FamilyAny); err == nil {
		t.Fatal("expected error for mixed address families")
	}
}

func TestEmptyNLRISelectsFamily(t *testing.T) {
	// A protocol-only IPv6 FlowSpec NLRI must still be family-scoped.
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecComponent(bgp.FLOW_SPEC_TYPE_IP_PROTO,
			[]*bgp.FlowSpecComponentItem{bgp.NewFlowSpecComponentItem(numOp(bgp.DEC_NUM_OP_EQ), 58)}),
	}
	p := pathWith(t, bgp.NewFlowSpecIPv6Unicast(comps), fsFamily(api.Family_AFI_IP6))
	r, err := ParsePath(p)
	if err != nil {
		t.Fatalf("ParsePath: %v", err)
	}
	if r.Family != FamilyIPv6 {
		t.Errorf("family = %v, want ipv6", r.Family)
	}
	if r.Protocol == nil || *r.Protocol != 58 {
		t.Errorf("protocol = %v, want 58", r.Protocol)
	}
}

func TestParseNLRIWithUnsupportedAction(t *testing.T) {
	comps := []bgp.FlowSpecComponentInterface{
		bgp.NewFlowSpecDestinationPrefix(bgp.NewIPAddrPrefix(24, "10.0.0.0")),
	}
	p := pathWith(t, bgp.NewFlowSpecIPv4Unicast(comps), fsFamily(api.Family_AFI_IP),
		bgp.NewRedirectTwoOctetAsSpecificExtended(65000, 10))

	if _, err := ParsePath(p); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("ParsePath err = %v, want ErrUnsupported", err)
	}
	nlri, err := ParseNLRI(p)
	if err != nil {
		t.Fatalf("ParseNLRI: %v", err)
	}
	if got := nlri.Key(); got != "family=ipv4;dst=10.0.0.0/24" {
		t.Fatalf("key = %q", got)
	}
	if nlri.Action != ActionPass {
		t.Fatalf("action = %v, want pass", nlri.Action)
	}
}
