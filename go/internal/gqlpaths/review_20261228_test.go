package gqlpaths

// Adversarial review 2026-12-28: state-changing query
// roots the verb lists missed (un- prefixed writes,
// leading-underscore fields, checkout/subscribe-class
// verbs) planned as reads and rendered into the aliased
// read query; merged-plan determinism. Failing-first.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
)

func TestReview20261228WriteNamedQueryNotRead(t *testing.T) {
	writes := []string{
		// un- prefixed reversals of listed verbs.
		"unpublishPost", "unfollowUser", "unblockUser",
		"unassignTicket", "unarchiveInvoice", "undeleteInvoice",
		"unsubscribePlan", "unlikePost", "unpinPost",
		"unmuteUser", "unbanUser", "unverifyEmail",
		// leading-underscore fields (valid GraphQL names).
		"_deleteInvoice", "_updateInvoice", "_removeInvoice",
		// state-changing verbs absent from both lists.
		"checkoutCart", "purchaseItem", "subscribePlan",
		"likePost", "upvotePost", "downvotePost", "banUser",
		"muteUser", "verifyEmail", "renewSubscription",
		"upgradePlan", "downgradePlan", "deployApp",
		"restartServer", "pauseSubscription", "resumeSubscription",
		"generateToken", "issueToken", "signDocument",
		"expireSession", "extendTrial", "installApp",
		"uninstallApp", "launchJob", "applyCoupon",
		"consumeCredit", "depositFunds", "starRepo",
		"pinPost", "openTicket", "startJob", "stopJob",
	}
	for _, field := range writes {
		probes := Plan([]graphql.Entry{{
			Operation: "query", RootField: field, Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"},
		}})
		if len(probes) != 1 || !probes[0].StateChanging {
			t.Errorf("%s planned as read: %+v", field, probes)
			continue
		}
		if q, _, err := AliasedReadQuery(probes); err == nil {
			t.Errorf("%s rendered into read query %q", field, q)
		}
		// Mislabelled probe defence: even Kind=direct,
		// StateChanging=false must not render.
		bad := []Probe{{Kind: KindDirect, Operation: "query",
			RootField: field, Endpoint: "/graphql",
			IDVariables: []string{"id"}}}
		if q, _, err := AliasedReadQuery(bad); err == nil {
			t.Errorf("mislabelled %s rendered into read query %q", field, q)
		}
	}
	// Positive controls: read lookalikes stay reads.
	reads := []string{
		"invoice", "invoices", "likedPosts", "likesCount",
		"unpublishedPosts", "purchases",
		"subscribers", "subscriptions", "verifiedUsers",
		"deployments", "generatedReports", "pinnedPosts",
		"startedAt", "starredRepos",
		"appliedCoupons", "viewer", "node", "searchInvoices",
		"settings", "address", "paymentMethods",
	}
	for _, field := range reads {
		probes := Plan([]graphql.Entry{{
			Operation: "query", RootField: field, Endpoint: "/graphql",
			Verdict: graphql.VerdictServed, IDVariables: []string{"id"},
		}})
		if len(probes) != 1 || probes[0].StateChanging {
			t.Errorf("read %s planned state-changing: %+v", field, probes)
		}
	}
	// A plain read still renders.
	probes := Plan([]graphql.Entry{{
		Operation: "query", RootField: "invoice", Endpoint: "/graphql",
		Verdict: graphql.VerdictServed, IDVariables: []string{"id"},
	}})
	q, _, err := AliasedReadQuery(probes)
	if err != nil || !strings.Contains(q, "invoice(id: $id)") {
		t.Errorf("read render lost: %q err=%v", q, err)
	}
}

// Merged same-path entries: ID variable / global-ID
// type order must not depend on entry order, or the
// rendered argument (pickArg fallback) and evidence
// packs stop reproducing.
func TestReview20261228PlanMergeDeterministic(t *testing.T) {
	a := graphql.Entry{Operation: "query", RootField: "invoice",
		Endpoint: "/graphql", Verdict: graphql.VerdictServed,
		IDVariables: []string{"zetaId"}, GlobalIDTypes: []string{"Zeta"}}
	b := graphql.Entry{Operation: "query", RootField: "invoice",
		Endpoint: "/graphql", Verdict: graphql.VerdictServed,
		IDVariables: []string{"alphaId"}, GlobalIDTypes: []string{"Alpha"}}
	p1 := Plan([]graphql.Entry{a, b})
	p2 := Plan([]graphql.Entry{b, a})
	if !reflect.DeepEqual(p1, p2) {
		t.Errorf("plan depends on entry order:\n%+v\n%+v", p1, p2)
	}
	q1, _, err1 := AliasedReadQuery(p1)
	q2, _, err2 := AliasedReadQuery(p2)
	if err1 != nil || err2 != nil || q1 != q2 {
		t.Errorf("rendered query depends on entry order: %q vs %q", q1, q2)
	}
}
