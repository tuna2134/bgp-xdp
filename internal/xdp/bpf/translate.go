package bpf

import (
	"encoding/binary"
	"net/netip"

	"github.com/bgp-xdp/bgp-xdp/internal/flowspec"
)

// Match flag bits, mirrored from bpf/xdp_flowspec.c.
const (
	matchDst       uint32 = 1 << 0
	matchSrc       uint32 = 1 << 1
	matchProto     uint32 = 1 << 2
	matchDstPort   uint32 = 1 << 3
	matchSrcPort   uint32 = 1 << 4
	matchAnyPort   uint32 = 1 << 5
	matchICMPType  uint32 = 1 << 6
	matchICMPCode  uint32 = 1 << 7
	matchTCPFlags  uint32 = 1 << 8
	matchDSCP      uint32 = 1 << 9
	matchFragments uint32 = 1 << 10
)

// Action values, mirrored from bpf/xdp_flowspec.c.
const (
	actionPass   uint32 = 0
	actionDrop   uint32 = 1
	actionPolice uint32 = 2
)

// Global counter slots, mirrored from bpf/xdp_flowspec.c.
const (
	statMax = 6
)

// toC translates a flowspec.Rule into the layout consumed by the XDP program.
func toC(r flowspec.Rule) xdpFlowspecFlowRule {
	c := xdpFlowspecFlowRule{
		Family: uint32(r.Family),
	}

	if r.HasDstPrefix() {
		c.Flags |= matchDst
		c.DstPlen = uint32(r.DstPrefix.Bits())
		c.DstAddr = addrWords(r.DstPrefix.Addr())
	}
	if r.HasSrcPrefix() {
		c.Flags |= matchSrc
		c.SrcPlen = uint32(r.SrcPrefix.Bits())
		c.SrcAddr = addrWords(r.SrcPrefix.Addr())
	}
	if r.Protocol != nil {
		c.Flags |= matchProto
		c.Proto = uint32(*r.Protocol)
	}
	if r.Port != nil {
		c.Flags |= matchAnyPort
		c.AnyPortMin = r.Port.Min
		c.AnyPortMax = r.Port.Max
	}
	if r.DstPort != nil {
		c.Flags |= matchDstPort
		c.DstPortMin = r.DstPort.Min
		c.DstPortMax = r.DstPort.Max
	}
	if r.SrcPort != nil {
		c.Flags |= matchSrcPort
		c.SrcPortMin = r.SrcPort.Min
		c.SrcPortMax = r.SrcPort.Max
	}
	if r.ICMPType != nil {
		c.Flags |= matchICMPType
		c.IcmpTypeMin = r.ICMPType.Min
		c.IcmpTypeMax = r.ICMPType.Max
	}
	if r.ICMPCode != nil {
		c.Flags |= matchICMPCode
		c.IcmpCodeMin = r.ICMPCode.Min
		c.IcmpCodeMax = r.ICMPCode.Max
	}
	if r.DSCP != nil {
		c.Flags |= matchDSCP
		c.DscpMin = r.DSCP.Min
		c.DscpMax = r.DSCP.Max
	}
	if r.TCPFlags != nil {
		c.Flags |= matchTCPFlags
		c.TcpFlagsVal = r.TCPFlags.Value
		c.TcpFlagsMask = r.TCPFlags.Mask
	}
	if r.Fragments != nil {
		c.Flags |= matchFragments
		c.FragMask = r.Fragments.Mask
		c.FragValue = r.Fragments.Value
	}

	c.Rate = r.RateBytes
	c.Burst = r.BurstBytes
	switch r.Action {
	case flowspec.ActionDrop:
		c.Action = actionDrop
	case flowspec.ActionPolice:
		c.Action = actionPolice
	default:
		c.Action = actionPass
	}
	return c
}

// addrWords splits an address into big-endian 32-bit words.  IPv4 addresses
// occupy the first word; the remaining words stay zero.
func addrWords(a netip.Addr) [4]uint32 {
	var out [4]uint32
	if a.Is4() {
		b := a.As4()
		out[0] = binary.BigEndian.Uint32(b[:])
		return out
	}
	b := a.As16()
	for i := 0; i < 4; i++ {
		out[i] = binary.BigEndian.Uint32(b[i*4 : i*4+4])
	}
	return out
}
