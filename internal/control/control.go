// Package control runs the embedded GoBGP server and reconciles the FlowSpec
// best-path table into the XDP rule set.
package control

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/server"

	"github.com/bgp-xdp/bgp-xdp/internal/flowspec"
)

// Peer is a BGP neighbor that may advertise FlowSpec routes.
type Peer struct {
	// Address is the neighbor IP address.
	Address string
	// ASN is the neighbor's autonomous system number.
	ASN uint32
}

// Config configures the embedded GoBGP server.
type Config struct {
	// ASN is the local autonomous system number.
	ASN uint32
	// RouterID must be a valid IPv4 address in dotted-quad form.
	RouterID string
	// ListenPort is the BGP TCP port (-1 disables the listener).
	ListenPort int32
	// ListenAddress is the local address the BGP listener binds to.
	ListenAddress string
	// GRPCAddr is where the gobgp gRPC API (used by the gobgp CLI) listens.
	GRPCAddr string
	// Peers are the configured neighbors.
	Peers []Peer
	// Logger receives GoBGP and controller logs.
	Logger *slog.Logger
	// Apply installs the full rule set into the data plane. Required.
	Apply func([]flowspec.Rule) error
}

// Controller owns the GoBGP server and the reconciled rule set.
type Controller struct {
	srv   *server.BgpServer
	cfg   Config
	log   *slog.Logger
	apply func([]flowspec.Rule) error

	mu    sync.Mutex
	rules map[string]flowspec.Rule

	cancel context.CancelFunc
}

// Start launches the BGP server, peers and the FlowSpec watcher.
func Start(ctx context.Context, cfg Config) (*Controller, error) {
	if cfg.ASN == 0 {
		return nil, fmt.Errorf("ASN must be set")
	}
	if ip := net.ParseIP(cfg.RouterID); ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("router-id %q is not a valid IPv4 address", cfg.RouterID)
	}
	if cfg.Apply == nil {
		return nil, fmt.Errorf("Apply callback is required")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}

	srv := server.NewBgpServer(
		server.GrpcListenAddress(cfg.GRPCAddr),
		server.LoggerOption(newBGPLogger(log)),
	)
	go srv.Serve()

	if err := srv.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{
			Asn:             cfg.ASN,
			RouterId:        cfg.RouterID,
			ListenPort:      cfg.ListenPort,
			ListenAddresses: []string{cfg.ListenAddress},
		},
	}); err != nil {
		srv.Stop()
		return nil, fmt.Errorf("start BGP: %w", err)
	}

	c := &Controller{
		srv:   srv,
		cfg:   cfg,
		log:   log,
		apply: cfg.Apply,
		rules: make(map[string]flowspec.Rule),
	}

	for _, p := range cfg.Peers {
		if err := c.addPeer(ctx, p); err != nil {
			c.Stop()
			return nil, err
		}
	}

	watchCtx, cancel := context.WithCancel(ctx)
	c.cancel = cancel
	if err := srv.WatchEvent(watchCtx, watchRequest(), func(r *api.WatchEventResponse) {
		if t := r.GetTable(); t != nil {
			c.handlePaths(t.GetPaths())
		}
	}); err != nil {
		c.Stop()
		return nil, fmt.Errorf("watch flowspec table: %w", err)
	}

	log.Info("bgp server started",
		"asn", cfg.ASN, "router_id", cfg.RouterID,
		"listen_port", cfg.ListenPort, "grpc", cfg.GRPCAddr, "peers", len(cfg.Peers))
	return c, nil
}

func watchRequest() *api.WatchEventRequest {
	return &api.WatchEventRequest{
		Table: &api.WatchEventRequest_Table{
			Filters: []*api.WatchEventRequest_Table_Filter{
				// Init=false: dump the current best paths first, then
				// stream changes (adds and withdrawals).
				{Type: api.WatchEventRequest_Table_Filter_BEST, Init: true},
			},
		},
		BatchSize: 64,
	}
}

func (c *Controller) addPeer(ctx context.Context, p Peer) error {
	ip := net.ParseIP(p.Address)
	if ip == nil {
		return fmt.Errorf("invalid peer address %q", p.Address)
	}
	if p.ASN == 0 {
		return fmt.Errorf("peer %s: ASN must be set", p.Address)
	}
	fam := &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_FLOW_SPEC_UNICAST}
	if ip.To4() == nil {
		fam.Afi = api.Family_AFI_IP6
	}
	if err := c.srv.AddPeer(ctx, &api.AddPeerRequest{
		Peer: &api.Peer{
			Conf: &api.PeerConf{
				NeighborAddress: p.Address,
				PeerAsn:         p.ASN,
			},
			AfiSafis: []*api.AfiSafi{
				{
					Config: &api.AfiSafiConfig{Family: fam, Enabled: true},
				},
			},
		},
	}); err != nil {
		return fmt.Errorf("add peer %s: %w", p.Address, err)
	}
	c.log.Info("bgp peer configured", "peer", p.Address, "asn", p.ASN, "family", fam)
	return nil
}

// handlePaths applies one batch of best-path changes.  Withdrawals are
// processed before announcements so a replaced path ends up installed even if
// the batch order is the other way around.
func (c *Controller) handlePaths(paths []*api.Path) {
	if len(paths) == 0 {
		return
	}

	var withdraws, adds []*api.Path
	for _, p := range paths {
		if !isFlowSpecPath(p) {
			continue
		}
		if p.GetIsWithdraw() {
			withdraws = append(withdraws, p)
		} else {
			adds = append(adds, p)
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	changed := false
	for _, p := range withdraws {
		r, err := flowspec.ParsePath(p)
		if err != nil {
			c.log.Warn("skipping unparsable flowspec withdrawal", "err", err)
			continue
		}
		key := r.Key()
		if _, ok := c.rules[key]; ok {
			delete(c.rules, key)
			changed = true
			c.log.Info("flowspec withdrawn", "nlri", key)
		}
	}
	for _, p := range adds {
		r, err := flowspec.ParsePath(p)
		if err != nil {
			c.log.Warn("skipping unsupported flowspec route",
				"err", err, "nlri", preview(p))
			// The NLRI may have replaced an enforceable path (for
			// example when an unsupported action was attached).
			// Withdraw the stale rule rather than keep enforcing it.
			if nlri, nerr := flowspec.ParseNLRI(p); nerr == nil {
				if key := nlri.Key(); hasKey(c.rules, key) {
					delete(c.rules, key)
					changed = true
					c.log.Info("flowspec rule withdrawn after unsupported update", "nlri", key)
				}
			}
			continue
		}
		key := r.Key()
		if old, ok := c.rules[key]; ok && old.Equal(r) {
			continue
		}
		c.rules[key] = r
		changed = true
	}

	if !changed {
		return
	}

	rules := make([]flowspec.Rule, 0, len(c.rules))
	for _, r := range c.rules {
		rules = append(rules, r)
	}
	if err := c.apply(rules); err != nil {
		c.log.Error("failed to apply flowspec rules", "err", err, "rules", len(rules))
		return
	}
	c.log.Info("flowspec rule set updated", "rules", len(rules))
}

// isFlowSpecPath filters the global best-path stream down to FlowSpec NLRI.
func isFlowSpecPath(p *api.Path) bool {
	fam := p.GetFamily()
	if fam == nil {
		return false
	}
	return fam.GetSafi() == api.Family_SAFI_FLOW_SPEC_UNICAST &&
		(fam.GetAfi() == api.Family_AFI_IP || fam.GetAfi() == api.Family_AFI_IP6)
}

func hasKey(m map[string]flowspec.Rule, key string) bool {
	_, ok := m[key]
	return ok
}

func preview(p *api.Path) string {
	if p == nil || p.Nlri == nil {
		return "<empty>"
	}
	return string(p.Nlri.MessageName())
}

// Stop shuts down the watcher and the BGP server.
func (c *Controller) Stop() {
	if c == nil {
		return
	}
	if c.cancel != nil {
		c.cancel()
	}
	if c.srv != nil {
		c.srv.Stop()
		c.srv = nil
	}
}
