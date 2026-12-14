package bpf

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"github.com/bgp-xdp/bgp-xdp/internal/flowspec"
)

// Mode selects how the XDP program is attached to the interface.
type Mode string

const (
	// ModeAuto prefers native driver mode and falls back to generic XDP.
	ModeAuto Mode = "auto"
	// ModeNative attaches in native (driver) mode.
	ModeNative Mode = "native"
	// ModeGeneric attaches in generic (skb) mode.
	ModeGeneric Mode = "generic"
)

// ParseMode validates a user supplied attach mode.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "", ModeAuto:
		return ModeAuto, nil
	case ModeNative:
		return ModeNative, nil
	case ModeGeneric:
		return ModeGeneric, nil
	default:
		return "", fmt.Errorf("unknown xdp mode %q (want auto, native or generic)", s)
	}
}

// Config configures the XDP node.
type Config struct {
	// Interface is the network interface to attach to.
	Interface string
	// Mode is the attach mode; zero value means ModeAuto.
	Mode Mode
	// Logger receives operational logs. Optional.
	Logger *slog.Logger
}

type installed struct {
	id   uint32
	rule flowspec.Rule
}

// Node owns the loaded XDP program, its attachment and the in-memory rule
// bookkeeping.
type Node struct {
	objs  xdpFlowspecObjects
	link  link.Link
	iface string
	mode  string
	log   *slog.Logger

	mu     sync.Mutex
	nextID uint32
	byKey  map[string]*installed
}

// Open loads the XDP program and attaches it to cfg.Interface.
//
// Requires CAP_BPF/CAP_NET_ADMIN (root or equivalent).  Use --dry-run in the
// daemon to run without this.
func Open(cfg Config) (*Node, error) {
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	ifaceName := cfg.Interface
	if ifaceName == "" {
		return nil, errors.New("interface is required")
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("look up interface %q: %w", ifaceName, err)
	}

	// Best effort: raise RLIMIT_MEMLOCK on kernels that still account BPF
	// memory against it.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Debug("could not raise memlock limit", "err", err)
	}

	var objs xdpFlowspecObjects
	if err := loadXdpFlowspecObjects(&objs, &ebpf.CollectionOptions{}); err != nil {
		return nil, fmt.Errorf("load xdp program: %w", err)
	}

	n := &Node{
		objs:  objs,
		iface: ifaceName,
		log:   log,
		byKey: make(map[string]*installed),
	}
	if err := n.objs.Ctl.Put(uint32(0), &xdpFlowspecCtl{}); err != nil {
		objs.Close()
		return nil, fmt.Errorf("initialize ctl map: %w", err)
	}

	l, mode, err := attachProgram(objs.XdpFlowspecProg, iface.Index, cfg.Mode)
	if err != nil {
		objs.Close()
		return nil, fmt.Errorf("attach xdp program to %s: %w", ifaceName, err)
	}
	n.link = l
	n.mode = mode

	info, _ := l.Info()
	log.Info("xdp program attached",
		"interface", ifaceName, "ifindex", iface.Index, "mode", mode, "link_id", info.ID)
	return n, nil
}

func attachProgram(prog *ebpf.Program, ifindex int, mode Mode) (link.Link, string, error) {
	type attempt struct {
		name  string
		flags link.XDPAttachFlags
	}
	var attempts []attempt

	switch mode {
	case ModeNative:
		attempts = []attempt{{"native", 0}}
	case ModeGeneric:
		attempts = []attempt{{"generic", link.XDPGenericMode}}
	default:
		attempts = []attempt{
			{"native", 0},
			{"generic", link.XDPGenericMode},
		}
	}

	var lastErr error
	for _, a := range attempts {
		l, err := link.AttachXDP(link.XDPOptions{
			Program:   prog,
			Interface: ifindex,
			Flags:     a.flags,
		})
		if err == nil {
			return l, a.name, nil
		}
		lastErr = err
	}
	return nil, "", lastErr
}

// Close detaches the XDP program and releases all resources.
func (n *Node) Close() error {
	if n == nil {
		return nil
	}
	var errs []error
	if n.link != nil {
		if err := n.link.Close(); err != nil {
			errs = append(errs, err)
		}
		n.link = nil
	}
	if err := n.objs.Close(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// Interface returns the attached interface name.
func (n *Node) Interface() string { return n.iface }

// Mode returns the attach mode actually used.
func (n *Node) Mode() string { return n.mode }

// ChangeSet describes the effect of Apply.
type ChangeSet struct {
	Added   int
	Updated int
	Removed int
	Total   int
}

// Apply replaces the enforced rule set with rules.
//
// Rule identities are derived from the FlowSpec NLRI, so IDs (and therefore
// counters) are stable across re-applies as long as an NLRI stays installed.
// Rules are evaluated most-specific-first by the data plane.
func (n *Node) Apply(rules []flowspec.Rule) (ChangeSet, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	flowspec.Sort(rules)
	desired := make(map[string]flowspec.Rule, len(rules))
	order := make([]string, 0, len(rules))
	for _, r := range rules {
		k := r.Key()
		if _, ok := desired[k]; ok {
			n.log.Warn("duplicate flowspec NLRI, keeping the more specific rule", "key", k)
			continue
		}
		desired[k] = r
		order = append(order, k)
	}

	var cs ChangeSet

	// Withdrawals first: drop rules that are no longer advertised.
	for k, inst := range n.byKey {
		if _, ok := desired[k]; ok {
			continue
		}
		if err := n.objs.Rules.Delete(&inst.id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return cs, fmt.Errorf("delete rule %d: %w", inst.id, err)
		}
		_ = n.objs.RuleStats.Delete(&inst.id)
		_ = n.objs.PoliceStates.Delete(&inst.id)
		delete(n.byKey, k)
		cs.Removed++
		n.log.Info("flowspec rule removed", "key", k, "id", inst.id)
	}

	// Insert or update the remaining rules.
	for _, k := range order {
		r := desired[k]
		if inst, ok := n.byKey[k]; ok {
			val := toC(r)
			if err := n.objs.Rules.Put(&inst.id, &val); err != nil {
				return cs, fmt.Errorf("update rule %d: %w", inst.id, err)
			}
			inst.rule = r
			cs.Updated++
			continue
		}

		id := n.nextID
		n.nextID++
		val := toC(r)
		if err := n.objs.Rules.Put(&id, &val); err != nil {
			return cs, fmt.Errorf("insert rule %d: %w", id, err)
		}
		// Pre-create per-CPU entries so the data plane can update them
		// without allocating on the fast path.
		if err := n.objs.RuleStats.Put(&id, []xdpFlowspecRuleStat{{}}); err != nil {
			return cs, fmt.Errorf("init rule stats %d: %w", id, err)
		}
		if err := n.objs.PoliceStates.Put(&id, []xdpFlowspecPoliceState{{}}); err != nil {
			return cs, fmt.Errorf("init police state %d: %w", id, err)
		}
		n.byKey[k] = &installed{id: id, rule: r}
		cs.Added++
		n.log.Info("flowspec rule installed", "key", k, "id", id, "action", r.Action.String())
	}

	if err := n.publishIndex(order); err != nil {
		return cs, err
	}
	cs.Total = len(desired)
	return cs, nil
}

// publishIndex rewrites the evaluation order visible to the data plane.
//
// The rule count is first reduced to zero so a packet can never observe an
// index entry that has not been written yet.  The short window fails open
// (packets pass), which is the safe behaviour for an enforcement plane that
// is being reconfigured.
func (n *Node) publishIndex(order []string) error {
	if err := n.objs.Ctl.Put(uint32(0), &xdpFlowspecCtl{}); err != nil {
		return fmt.Errorf("reset rule count: %w", err)
	}
	for i, k := range order {
		inst := n.byKey[k]
		if inst == nil {
			continue
		}
		idx := uint32(i)
		if err := n.objs.RuleIndex.Put(&idx, &inst.id); err != nil {
			return fmt.Errorf("write rule index %d: %w", i, err)
		}
	}
	return n.objs.Ctl.Put(uint32(0), &xdpFlowspecCtl{NrRules: uint32(len(order))})
}

// GlobalCounters are the aggregate data plane counters.
type GlobalCounters struct {
	Packets       uint64 `json:"packets"`
	Bytes         uint64 `json:"bytes"`
	Passed        uint64 `json:"passed"`
	Dropped       uint64 `json:"dropped"`
	PoliceDropped uint64 `json:"police_dropped"`
	ParseErrors   uint64 `json:"parse_errors"`
}

// RuleCounters are the counters attached to one installed rule.
type RuleCounters struct {
	ID      uint32 `json:"id"`
	Key     string `json:"key"`
	Rule    string `json:"rule"`
	Action  string `json:"action"`
	Source  string `json:"source,omitempty"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// Snapshot is a point-in-time view of the data plane.
type Snapshot struct {
	Interface string         `json:"interface"`
	Mode      string         `json:"mode"`
	Time      time.Time      `json:"time"`
	Global    GlobalCounters `json:"global"`
	Rules     []RuleCounters `json:"rules"`
}

// Stats reads all counters.  Per-CPU map values are summed across CPUs.
func (n *Node) Stats() (Snapshot, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	snap := Snapshot{
		Interface: n.iface,
		Mode:      n.mode,
		Time:      time.Now(),
		Rules:     make([]RuleCounters, 0, len(n.byKey)),
	}

	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return snap, fmt.Errorf("query possible CPUs: %w", err)
	}

	var g [statMax]uint64
	for i := 0; i < statMax; i++ {
		key := uint32(i)
		vals := make([]uint64, cpus)
		if err := n.objs.GlobalStats.Lookup(&key, vals); err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			return snap, fmt.Errorf("read global stat %d: %w", i, err)
		}
		for _, v := range vals {
			g[i] += v
		}
	}
	snap.Global = GlobalCounters{
		Packets:       g[0],
		Bytes:         g[1],
		Passed:        g[2],
		Dropped:       g[3],
		PoliceDropped: g[4],
		ParseErrors:   g[5],
	}

	for k, inst := range n.byKey {
		rc := RuleCounters{
			ID:     inst.id,
			Key:    k,
			Rule:   inst.rule.String(),
			Action: inst.rule.Action.String(),
			Source: inst.rule.Source,
		}
		vals := make([]xdpFlowspecRuleStat, cpus)
		if err := n.objs.RuleStats.Lookup(&inst.id, vals); err == nil {
			for _, v := range vals {
				rc.Packets += v.Packets
				rc.Bytes += v.Bytes
			}
		}
		snap.Rules = append(snap.Rules, rc)
	}
	sort.Slice(snap.Rules, func(i, j int) bool { return snap.Rules[i].Key < snap.Rules[j].Key })
	return snap, nil
}

// ruleLayout documents the ABI between bpf/xdp_flowspec.c and this package.
const (
	flowRuleSize = 88
)

func init() {
	if got := unsafe.Sizeof(xdpFlowspecFlowRule{}); got != flowRuleSize {
		panic(fmt.Sprintf("flow rule layout changed: Go=%d C=%d; regenerate bpf bindings", got, flowRuleSize))
	}
}
