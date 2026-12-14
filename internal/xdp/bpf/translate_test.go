package bpf

import (
	"net/netip"
	"testing"

	"github.com/bgp-xdp/bgp-xdp/internal/flowspec"
)

func TestAddrWords(t *testing.T) {
	v4 := addrWords(netip.MustParseAddr("192.0.2.1"))
	if v4 != [4]uint32{0xc0000201, 0, 0, 0} {
		t.Fatalf("v4 words = %#v", v4)
	}
	v6 := addrWords(netip.MustParseAddr("2001:db8::1"))
	want := [4]uint32{0x20010db8, 0, 0, 1}
	if v6 != want {
		t.Fatalf("v6 words = %#v, want %#v", v6, want)
	}
}

func TestToCFullRule(t *testing.T) {
	proto := uint8(6)
	dst := netip.MustParsePrefix("10.1.0.0/16")
	src := netip.MustParsePrefix("192.0.2.0/24")
	r := flowspec.Rule{
		Family:     flowspec.FamilyIPv4,
		DstPrefix:  dst,
		SrcPrefix:  src,
		Protocol:   &proto,
		DstPort:    &flowspec.PortRange{Min: 80, Max: 80},
		SrcPort:    &flowspec.PortRange{Min: 1024, Max: 65535},
		TCPFlags:   &flowspec.TCPFlags{Value: 0x02, Mask: 0x12},
		Fragments:  &flowspec.FragmentMatch{Value: flowspec.FragIs, Mask: flowspec.FragIs | flowspec.FragFirst},
		DSCP:       &flowspec.NumRange{Min: 46, Max: 46},
		Action:     flowspec.ActionPolice,
		RateBytes:  1_000_000,
		BurstBytes: 100_000,
	}
	c := toC(r)

	for name, got := range map[string]uint32{
		"dst":   c.Flags & matchDst,
		"src":   c.Flags & matchSrc,
		"proto": c.Flags & matchProto,
		"dport": c.Flags & matchDstPort,
		"sport": c.Flags & matchSrcPort,
		"tcpfl": c.Flags & matchTCPFlags,
		"frag":  c.Flags & matchFragments,
		"dscp":  c.Flags & matchDSCP,
	} {
		if got == 0 {
			t.Errorf("flag %s not set (flags=%#x)", name, c.Flags)
		}
	}
	if c.Family != 4 {
		t.Errorf("family = %d", c.Family)
	}
	if c.Proto != 6 || c.DstPortMin != 80 || c.DstPortMax != 80 {
		t.Errorf("proto/ports = %d/%d-%d", c.Proto, c.DstPortMin, c.DstPortMax)
	}
	if c.SrcPortMin != 1024 || c.SrcPortMax != 65535 {
		t.Errorf("src ports = %d-%d", c.SrcPortMin, c.SrcPortMax)
	}
	if c.SrcPlen != 24 || c.DstPlen != 16 {
		t.Errorf("prefix lengths = %d/%d", c.SrcPlen, c.DstPlen)
	}
	if c.DstAddr[0] != 0x0a010000 || c.SrcAddr[0] != 0xc0000200 {
		t.Errorf("addresses = %#x/%#x", c.DstAddr[0], c.SrcAddr[0])
	}
	if c.Action != actionPolice || c.Rate != 1_000_000 || c.Burst != 100_000 {
		t.Errorf("action/rate/burst = %d/%d/%d", c.Action, c.Rate, c.Burst)
	}
	if c.TcpFlagsVal != 0x02 || c.TcpFlagsMask != 0x12 {
		t.Errorf("tcp flags = %#x/%#x", c.TcpFlagsVal, c.TcpFlagsMask)
	}
	if c.FragValue != flowspec.FragIs || c.FragMask != flowspec.FragIs|flowspec.FragFirst {
		t.Errorf("frag = %#x/%#x", c.FragValue, c.FragMask)
	}
	if c.DscpMin != 46 || c.DscpMax != 46 {
		t.Errorf("dscp = %d-%d", c.DscpMin, c.DscpMax)
	}
}

func TestToCIPv6(t *testing.T) {
	dst := netip.MustParsePrefix("2001:db8:1::/64")
	r := flowspec.Rule{Family: flowspec.FamilyIPv6, DstPrefix: dst, Action: flowspec.ActionDrop}
	c := toC(r)
	if c.Family != 6 || c.DstPlen != 64 {
		t.Fatalf("family/plen = %d/%d", c.Family, c.DstPlen)
	}
	if c.DstAddr != [4]uint32{0x20010db8, 0x00010000, 0, 0} {
		t.Fatalf("dst addr = %#v", c.DstAddr)
	}
	if c.Action != actionDrop {
		t.Fatalf("action = %d", c.Action)
	}
}

func TestToCDefaultsToPass(t *testing.T) {
	c := toC(flowspec.Rule{Family: flowspec.FamilyIPv4})
	if c.Action != actionPass {
		t.Fatalf("action = %d, want pass", c.Action)
	}
}
