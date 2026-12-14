// SPDX-License-Identifier: GPL-2.0
/*
 * xdp_flowspec.c - BGP FlowSpec (RFC 8955/8956) enforcement in XDP.
 *
 * The program is deliberately self-contained: it only needs clang with the BPF
 * target and the small bpf_helpers.h next to this file.  The control plane
 * (Go, cilium/ebpf) owns all maps:
 *
 *   rules         HASH   rule id            -> struct flow_rule
 *   rule_index    ARRAY  evaluation slot    -> rule id (ordered by priority)
 *   ctl           ARRAY  index 0            -> { nr_rules }
 *   global_stats  PERCPU_ARRAY counter slot -> packets/bytes
 *   rule_stats    PERCPU_HASH rule id       -> { packets, bytes }
 *   police_states PERCPU_HASH rule id       -> token bucket state
 *
 * Rules are evaluated in rule_index order and the first fully matching rule
 * wins.  A rule that matches nothing (flags == 0) matches every packet, which
 * is only installed for the synthetic "default" action, never by the parser.
 *
 * Supported match components: destination/source IPv4 and IPv6 prefixes,
 * IP protocol / IPv6 next header, L4 source/destination/any port, ICMP type
 * and code, TCP flags, DSCP and IP fragmentation flags.
 *
 * Supported actions: pass, drop, and police (traffic-rate token bucket).
 */
#include "bpf_helpers.h"

#define MAX_RULES 1024

/* Match flags: a bit set means "this field is part of the rule". */
#define FS_MATCH_DST (1u << 0)
#define FS_MATCH_SRC (1u << 1)
#define FS_MATCH_PROTO (1u << 2)
#define FS_MATCH_DST_PORT (1u << 3)
#define FS_MATCH_SRC_PORT (1u << 4)
#define FS_MATCH_ANY_PORT (1u << 5)
#define FS_MATCH_ICMP_TYPE (1u << 6)
#define FS_MATCH_ICMP_CODE (1u << 7)
#define FS_MATCH_TCP_FLAGS (1u << 8)
#define FS_MATCH_DSCP (1u << 9)
#define FS_MATCH_FRAGMENT (1u << 10)

/* Fragment bits, mirrored by the Go side. */
#define FS_FRAG_IS (1u << 0)
#define FS_FRAG_FIRST (1u << 1)
#define FS_FRAG_LAST (1u << 2)
#define FS_FRAG_DONT (1u << 3)

/* Rule actions. */
#define FS_ACTION_PASS 0
#define FS_ACTION_DROP 1
#define FS_ACTION_POLICE 2

/* Families. */
#define FS_FAMILY_ANY 0
#define FS_FAMILY_IPV4 4
#define FS_FAMILY_IPV6 6

/* Global statistics slots. */
#define STAT_PACKETS 0
#define STAT_BYTES 1
#define STAT_PASSED 2
#define STAT_DROPPED 3
#define STAT_POLICE_DROPPED 4
#define STAT_PARSE_ERRORS 5
#define STAT_MAX 6

#define XDP_ABORTED 0
#define XDP_DROP 1
#define XDP_PASS 2
#define XDP_TX 3
#define XDP_REDIRECT 4

struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

struct ethhdr {
	__u8 dst[6];
	__u8 src[6];
	__u16 proto;
} __attribute__((packed));

struct vlan_hdr {
	__u16 tci;
	__u16 proto;
} __attribute__((packed));

struct iphdr {
	__u8 ihl_version;
	__u8 tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
} __attribute__((packed));

struct ipv6hdr {
	__u8 version_tc_flow[4];
	__u16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u8 saddr[16];
	__u8 daddr[16];
} __attribute__((packed));

struct frag_hdr {
	__u8 nexthdr;
	__u8 reserved;
	__u16 frag_off;
	__u32 identification;
} __attribute__((packed));

struct ext_hdr {
	__u8 nexthdr;
	__u8 hdrlen;
} __attribute__((packed));

struct tcphdr {
	__u16 source;
	__u16 dest;
	__u32 seq;
	__u32 ack_seq;
	__u8 doff_res;
	__u8 flags;
	__u16 window;
	__u16 check;
	__u16 urg;
} __attribute__((packed));

struct udphdr {
	__u16 source;
	__u16 dest;
	__u16 len;
	__u16 check;
} __attribute__((packed));

struct icmphdr {
	__u8 type;
	__u8 code;
	__u16 checksum;
	__u32 rest;
} __attribute__((packed));

enum {
	ETH_P_8021Q = 0x8100,
	ETH_P_8021AD = 0x88a8,
	ETH_P_IP = 0x0800,
	ETH_P_IPV6 = 0x86dd,
};

enum {
	IPPROTO_HOPOPTS = 0,
	IPPROTO_ICMP = 1,
	IPPROTO_TCP = 6,
	IPPROTO_UDP = 17,
	IPPROTO_ROUTING = 43,
	IPPROTO_FRAGMENT = 44,
	IPPROTO_AH = 51,
	IPPROTO_ICMPV6 = 58,
	IPPROTO_DSTOPTS = 60,
};

/* Value layout is mirrored by the generated Go types (bpf2go / BTF). */
struct flow_rule {
	__u32 flags;
	__u32 family;
	__u32 proto;
	__u32 action;
	__u32 rate; /* bytes per second, used by FS_ACTION_POLICE */
	__u32 burst; /* token bucket depth in bytes */
	__u16 src_port_min;
	__u16 src_port_max;
	__u16 dst_port_min;
	__u16 dst_port_max;
	__u16 any_port_min;
	__u16 any_port_max;
	__u8 icmp_type_min;
	__u8 icmp_type_max;
	__u8 icmp_code_min;
	__u8 icmp_code_max;
	__u8 dscp_min;
	__u8 dscp_max;
	__u8 tcp_flags_val;
	__u8 tcp_flags_mask;
	__u8 frag_mask;
	__u8 frag_value;
	__u8 pad0[2];
	__u32 src_plen;
	__u32 dst_plen;
	__u32 src_addr[4];
	__u32 dst_addr[4];
};

struct ctl {
	__u32 nr_rules;
	__u32 pad;
};

struct rule_stat {
	__u64 packets;
	__u64 bytes;
};

struct police_state {
	__u64 tokens;
	__u64 last_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_RULES);
	__type(key, __u32);
	__type(value, struct flow_rule);
} rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, MAX_RULES);
	__type(key, __u32);
	__type(value, __u32);
} rule_index SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ctl);
} ctl SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} global_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_RULES);
	__type(key, __u32);
	__type(value, struct rule_stat);
} rule_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_RULES);
	__type(key, __u32);
	__type(value, struct police_state);
} police_states SEC(".maps");

struct pkt_info {
	__u8 family;
	__u8 proto;
	__u8 ports_valid;
	__u8 tcp_flags;
	__u8 dscp;
	__u8 frag_bits;
	__u8 icmp_type;
	__u8 icmp_code;
	__u16 sport;
	__u16 dport;
	__u32 src[4];
	__u32 dst[4];
};

struct eval_ctx {
	struct pkt_info pkt;
	__u32 found;
	__u32 action;
	__u32 rule_id;
	__u32 rate;
	__u32 burst;
};

static __always_inline void stat_add(__u32 idx, __u64 delta)
{
	__u64 *val = bpf_map_lookup_elem(&global_stats, &idx);

	if (val)
		*val += delta;
}

static __always_inline void rule_count(__u32 id, __u32 len)
{
	struct rule_stat *st = bpf_map_lookup_elem(&rule_stats, &id);

	if (st) {
		st->packets += 1;
		st->bytes += len;
	}
}

static __always_inline int parse_l4(void *data, void *data_end, __u32 off,
				    struct pkt_info *p)
{
	switch (p->proto) {
	case IPPROTO_TCP: {
		struct tcphdr *tcp = data + off;

		if ((void *)(tcp + 1) > data_end)
			return 0;
		p->sport = bpf_ntohs(tcp->source);
		p->dport = bpf_ntohs(tcp->dest);
		p->tcp_flags = tcp->flags;
		p->ports_valid = 1;
		break;
	}
	case IPPROTO_UDP: {
		struct udphdr *udp = data + off;

		if ((void *)(udp + 1) > data_end)
			return 0;
		p->sport = bpf_ntohs(udp->source);
		p->dport = bpf_ntohs(udp->dest);
		p->ports_valid = 1;
		break;
	}
	case IPPROTO_ICMP:
	case IPPROTO_ICMPV6: {
		struct icmphdr *icmp = data + off;

		if ((void *)(icmp + 1) > data_end)
			return 0;
		p->icmp_type = icmp->type;
		p->icmp_code = icmp->code;
		break;
	}
	default:
		break;
	}
	return 0;
}

static __always_inline int parse_ipv4(void *data, void *data_end, __u32 off,
				      struct pkt_info *p)
{
	struct iphdr *iph = data + off;
	__u32 ihl, l4off;
	__u16 frag_off;

	if ((void *)(iph + 1) > data_end)
		return -1;
	if ((iph->ihl_version >> 4) != 4)
		return -1;
	ihl = (__u32)(iph->ihl_version & 0x0f) * 4;
	if (ihl < 20)
		return -1;
	l4off = off + ihl;
	if (data + l4off > data_end)
		return -1;

	p->family = 4;
	p->dscp = iph->tos >> 2;
	p->proto = iph->protocol;
	/* Normalise addresses to host order so the prefix mask arithmetic
	 * below works the same way on little- and big-endian targets. */
	p->src[0] = bpf_ntohl(iph->saddr);
	p->src[1] = 0;
	p->src[2] = 0;
	p->src[3] = 0;
	p->dst[0] = bpf_ntohl(iph->daddr);
	p->dst[1] = 0;
	p->dst[2] = 0;
	p->dst[3] = 0;

	frag_off = bpf_ntohs(iph->frag_off);
	p->frag_bits = 0;
	if (frag_off & 0x2000) /* MF */
		p->frag_bits |= FS_FRAG_IS;
	if (frag_off & 0x4000) /* DF */
		p->frag_bits |= FS_FRAG_DONT;
	if (frag_off & 0x1fff) {
		p->frag_bits |= FS_FRAG_IS | FS_FRAG_LAST;
		/* Non-initial fragment: the L4 header is not present. */
		return 0;
	}
	if (frag_off & 0x2000)
		p->frag_bits |= FS_FRAG_FIRST;

	return parse_l4(data, data_end, l4off, p);
}

static __always_inline int parse_ipv6(void *data, void *data_end, __u32 off,
				      struct pkt_info *p)
{
	struct ipv6hdr *ip6 = data + off;
	__u32 l4off = off + 40;
	__u32 version;
	__u8 nh;
	int i;

	if ((void *)(ip6 + 1) > data_end)
		return -1;
	version = ip6->version_tc_flow[0] >> 4;
	if (version != 6)
		return -1;

	p->family = 6;
	p->dscp = (ip6->version_tc_flow[1] >> 2) & 0x3f;
	p->src[0] = bpf_ntohl(*(__u32 *)(ip6->saddr));
	p->src[1] = bpf_ntohl(*(__u32 *)(ip6->saddr + 4));
	p->src[2] = bpf_ntohl(*(__u32 *)(ip6->saddr + 8));
	p->src[3] = bpf_ntohl(*(__u32 *)(ip6->saddr + 12));
	p->dst[0] = bpf_ntohl(*(__u32 *)(ip6->daddr));
	p->dst[1] = bpf_ntohl(*(__u32 *)(ip6->daddr + 4));
	p->dst[2] = bpf_ntohl(*(__u32 *)(ip6->daddr + 8));
	p->dst[3] = bpf_ntohl(*(__u32 *)(ip6->daddr + 12));

	nh = ip6->nexthdr;
	p->frag_bits = 0;
	/* Walk a bounded number of extension headers to find L4. */
#pragma unroll
	for (i = 0; i < 4; i++) {
		if (nh == IPPROTO_TCP || nh == IPPROTO_UDP ||
		    nh == IPPROTO_ICMPV6)
			break;
		if (nh == IPPROTO_FRAGMENT) {
			struct frag_hdr *fh = data + l4off;
			__u16 fo;
			__u32 frag_off;

			if ((void *)(fh + 1) > data_end)
				return -1;
			fo = bpf_ntohs(fh->frag_off);
			frag_off = fo & 0xfff8;
			if (fo & 0x1)
				p->frag_bits |= FS_FRAG_IS;
			if (frag_off) {
				p->frag_bits |= FS_FRAG_IS | FS_FRAG_LAST;
				p->proto = fh->nexthdr;
				return 0;
			}
			if (fo & 0x1)
				p->frag_bits |= FS_FRAG_FIRST;
			nh = fh->nexthdr;
			l4off += 8;
			continue;
		}
		if (nh == IPPROTO_HOPOPTS || nh == IPPROTO_ROUTING ||
		    nh == IPPROTO_DSTOPTS) {
			struct ext_hdr *eh = data + l4off;
			__u32 len;

			if ((void *)(eh + 1) > data_end)
				return -1;
			len = ((__u32)eh->hdrlen + 1) * 8;
			nh = eh->nexthdr;
			l4off += len;
			continue;
		}
		if (nh == IPPROTO_AH) {
			struct ext_hdr *eh = data + l4off;
			__u32 len;

			if ((void *)(eh + 1) > data_end)
				return -1;
			len = ((__u32)eh->hdrlen + 2) * 4;
			nh = eh->nexthdr;
			l4off += len;
			continue;
		}
		/* ESP/unknown: no L4 header available. */
		p->proto = nh;
		return 0;
	}
	if (data + l4off > data_end)
		return -1;
	p->proto = nh;
	return parse_l4(data, data_end, l4off, p);
}

static __always_inline int parse_packet(void *data, void *data_end,
					struct pkt_info *p)
{
	struct ethhdr *eth = data;
	__u16 proto;
	__u32 off = sizeof(*eth);
	int i;

	if ((void *)(eth + 1) > data_end)
		return -1;
	proto = bpf_ntohs(eth->proto);
	/* Support up to two stacked VLAN tags (802.1Q / 802.1ad). */
#pragma unroll
	for (i = 0; i < 2; i++) {
		struct vlan_hdr *vh;

		if (proto != ETH_P_8021Q && proto != ETH_P_8021AD)
			break;
		vh = data + off;
		if ((void *)(vh + 1) > data_end)
			return -1;
		proto = bpf_ntohs(vh->proto);
		off += sizeof(*vh);
	}
	if (proto == ETH_P_IP)
		return parse_ipv4(data, data_end, off, p);
	if (proto == ETH_P_IPV6)
		return parse_ipv6(data, data_end, off, p);
	return -1;
}

static __always_inline int in_range(__u32 v, __u32 min, __u32 max)
{
	return v >= min && v <= max;
}

static __always_inline int ipv4_prefix_match(const __u32 key[4],
					     const __u32 prefix[4],
					     __u32 plen)
{
	__u32 mask;

	if (plen == 0)
		return 1;
	if (plen > 32)
		plen = 32;
	mask = plen == 32 ? 0xffffffffu : (0xffffffffu << (32 - plen));
	return (key[0] & mask) == (prefix[0] & mask);
}

static __always_inline int ipv6_prefix_match(const __u32 key[4],
					     const __u32 prefix[4],
					     __u32 plen)
{
	int i;

	if (plen == 0)
		return 1;
	if (plen > 128)
		plen = 128;
#pragma unroll
	for (i = 0; i < 4; i++) {
		__u32 bits = plen > (__u32)(i * 32) ? plen - (__u32)(i * 32) : 0;
		__u32 mask;

		if (bits == 0)
			break;
		mask = bits >= 32 ? 0xffffffffu
				  : (0xffffffffu << (32 - bits));
		if ((key[i] & mask) != (prefix[i] & mask))
			return 0;
	}
	return 1;
}

static __always_inline int rule_matches(const struct flow_rule *r,
					const struct pkt_info *p)
{
	if (r->family != FS_FAMILY_ANY && r->family != p->family)
		return 0;
	if (r->flags & FS_MATCH_DST) {
		if (p->family == 4) {
			if (!ipv4_prefix_match(p->dst, r->dst_addr,
					       r->dst_plen))
				return 0;
		} else if (!ipv6_prefix_match(p->dst, r->dst_addr,
					      r->dst_plen)) {
			return 0;
		}
	}
	if (r->flags & FS_MATCH_SRC) {
		if (p->family == 4) {
			if (!ipv4_prefix_match(p->src, r->src_addr,
					       r->src_plen))
				return 0;
		} else if (!ipv6_prefix_match(p->src, r->src_addr,
					      r->src_plen)) {
			return 0;
		}
	}
	if (r->flags & FS_MATCH_PROTO) {
		if (p->proto != (__u8)r->proto)
			return 0;
	}
	if (r->flags & FS_MATCH_SRC_PORT) {
		if (!p->ports_valid || !in_range(p->sport, r->src_port_min,
						 r->src_port_max))
			return 0;
	}
	if (r->flags & FS_MATCH_DST_PORT) {
		if (!p->ports_valid || !in_range(p->dport, r->dst_port_min,
						 r->dst_port_max))
			return 0;
	}
	if (r->flags & FS_MATCH_ANY_PORT) {
		if (!p->ports_valid)
			return 0;
		if (!in_range(p->sport, r->any_port_min, r->any_port_max) &&
		    !in_range(p->dport, r->any_port_min, r->any_port_max))
			return 0;
	}
	if (r->flags & FS_MATCH_ICMP_TYPE) {
		if (p->proto != IPPROTO_ICMP && p->proto != IPPROTO_ICMPV6)
			return 0;
		if (!in_range(p->icmp_type, r->icmp_type_min,
			      r->icmp_type_max))
			return 0;
	}
	if (r->flags & FS_MATCH_ICMP_CODE) {
		if (p->proto != IPPROTO_ICMP && p->proto != IPPROTO_ICMPV6)
			return 0;
		if (!in_range(p->icmp_code, r->icmp_code_min,
			      r->icmp_code_max))
			return 0;
	}
	if (r->flags & FS_MATCH_TCP_FLAGS) {
		if (p->proto != IPPROTO_TCP)
			return 0;
		if ((p->tcp_flags & r->tcp_flags_mask) != r->tcp_flags_val)
			return 0;
	}
	if (r->flags & FS_MATCH_DSCP) {
		if (!in_range(p->dscp, r->dscp_min, r->dscp_max))
			return 0;
	}
	if (r->flags & FS_MATCH_FRAGMENT) {
		if ((p->frag_bits & r->frag_mask) != r->frag_value)
			return 0;
	}
	return 1;
}

static long check_rule(__u32 i, void *vctx)
{
	struct eval_ctx *ctx = vctx;
	__u32 *idp;
	__u32 id;
	struct flow_rule *r;

	idp = bpf_map_lookup_elem(&rule_index, &i);
	if (!idp)
		return 0;
	id = *idp;
	r = bpf_map_lookup_elem(&rules, &id);
	if (!r)
		return 0;
	if (!rule_matches(r, &ctx->pkt))
		return 0;

	ctx->found = 1;
	ctx->action = r->action;
	ctx->rate = r->rate;
	ctx->burst = r->burst;
	ctx->rule_id = id;
	/* Non-zero return stops bpf_loop: first match wins. */
	return 1;
}

/*
 * Token bucket in bytes.  Returns 1 to let the packet through, 0 to drop it.
 * rate is in bytes/second and burst (bytes) is pre-computed by the Go side.
 */
static __always_inline int police_allow(__u32 id, __u32 len, __u32 rate,
					__u32 burst)
{
	struct police_state *st;
	__u64 now, delta, tokens;

	if (rate == 0 || burst == 0)
		return 0;
	st = bpf_map_lookup_elem(&police_states, &id);
	if (!st)
		return 1; /* fail open if the control plane lost state */

	now = bpf_ktime_get_ns();
	tokens = st->tokens;
	if (st->last_ns == 0) {
		tokens = burst;
	} else {
		delta = now - st->last_ns;
		/* Never credit more than one second worth of tokens at once. */
		if (delta > 1000000000ULL)
			delta = 1000000000ULL;
		tokens += (delta * (__u64)rate) / 1000000000ULL;
		if (tokens > burst)
			tokens = burst;
	}
	st->last_ns = now;

	if (tokens < len) {
		st->tokens = tokens;
		return 0;
	}
	st->tokens = tokens - len;
	return 1;
}

SEC("xdp")
int xdp_flowspec_prog(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 len = (__u32)(data_end - data);
	struct pkt_info p = {};
	struct eval_ctx e = {};
	__u32 zero = 0;
	struct ctl *c;
	__u32 nr;

	stat_add(STAT_PACKETS, 1);
	stat_add(STAT_BYTES, len);

	c = bpf_map_lookup_elem(&ctl, &zero);
	nr = c ? c->nr_rules : 0;
	if (nr > MAX_RULES)
		nr = MAX_RULES;

	if (parse_packet(data, data_end, &p) < 0) {
		stat_add(STAT_PARSE_ERRORS, 1);
		stat_add(STAT_PASSED, 1);
		return XDP_PASS;
	}
	if (nr == 0) {
		stat_add(STAT_PASSED, 1);
		return XDP_PASS;
	}

	e.pkt = p;
	bpf_loop(nr, check_rule, &e, 0);

	if (!e.found) {
		stat_add(STAT_PASSED, 1);
		return XDP_PASS;
	}

	rule_count(e.rule_id, len);

	if (e.action == FS_ACTION_DROP) {
		stat_add(STAT_DROPPED, 1);
		return XDP_DROP;
	}
	if (e.action == FS_ACTION_POLICE) {
		if (!police_allow(e.rule_id, len, e.rate, e.burst)) {
			stat_add(STAT_POLICE_DROPPED, 1);
			return XDP_DROP;
		}
	}
	stat_add(STAT_PASSED, 1);
	return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
