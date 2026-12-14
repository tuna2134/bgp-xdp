package control

import (
	"log/slog"
	"testing"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/apiutil"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/bgp-xdp/bgp-xdp/internal/flowspec"
)

func newTestController() (*Controller, *[][]flowspec.Rule) {
	var applied [][]flowspec.Rule
	c := &Controller{
		log:   slog.New(slog.NewTextHandler(discardWriter{}, &slog.HandlerOptions{Level: slog.LevelError})),
		rules: make(map[string]flowspec.Rule),
		apply: func(rules []flowspec.Rule) error {
			cp := make([]flowspec.Rule, len(rules))
			copy(cp, rules)
			applied = append(applied, cp)
			return nil
		},
	}
	return c, &applied
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func TestHandlePathsUnsupportedUpdateWithdrawsStaleRule(t *testing.T) {
	t.Helper()

	dst := bgp.NewFlowSpecDestinationPrefix(bgp.NewIPAddrPrefix(24, "203.0.113.0"))
	nlri := bgp.NewFlowSpecIPv4Unicast([]bgp.FlowSpecComponentInterface{dst})
	nlriAny, err := apiutil.MarshalNLRI(nlri)
	if err != nil {
		t.Fatalf("marshal NLRI: %v", err)
	}
	fam := &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_FLOW_SPEC_UNICAST}

	addAttrs := func(comms ...bgp.ExtendedCommunityInterface) []*anypb.Any {
		attr, err := apiutil.NewExtendedCommunitiesAttributeFromNative(
			bgp.NewPathAttributeExtendedCommunities(comms))
		if err != nil {
			t.Fatalf("marshal communities: %v", err)
		}
		an, err := anypb.New(attr)
		if err != nil {
			t.Fatalf("pack communities: %v", err)
		}
		return []*anypb.Any{an}
	}

	discard := &api.Path{Nlri: nlriAny, Family: fam, Pattrs: addAttrs(bgp.NewTrafficRateExtended(0, 0))}
	redirect := &api.Path{Nlri: nlriAny, Family: fam,
		Pattrs: addAttrs(bgp.NewRedirectTwoOctetAsSpecificExtended(65000, 10))}

	c, applied := newTestController()

	c.handlePaths([]*api.Path{discard})
	if got := len(c.rules); got != 1 {
		t.Fatalf("after discard: %d rules, want 1", got)
	}
	if len(*applied) != 1 || (*applied)[0][0].Action != flowspec.ActionDrop {
		t.Fatalf("apply after discard = %+v", *applied)
	}

	// The same NLRI is re-announced with a redirect action we cannot
	// enforce.  The stale drop rule must be withdrawn.
	c.handlePaths([]*api.Path{redirect})
	if got := len(c.rules); got != 0 {
		t.Fatalf("after unsupported update: %d rules, want 0", got)
	}
	if got := len(*applied); got != 2 {
		t.Fatalf("apply count = %d, want 2", got)
	}
	if len((*applied)[1]) != 0 {
		t.Fatalf("applied rules after unsupported update = %+v, want empty", (*applied)[1])
	}

	// A withdrawal for the same NLRI is a no-op.
	withdraw := &api.Path{Nlri: nlriAny, Family: fam, IsWithdraw: true}
	c.handlePaths([]*api.Path{withdraw})
	if got := len(*applied); got != 2 {
		t.Fatalf("apply count after no-op withdraw = %d, want 2", got)
	}
}
