package oracle

import (
	"fmt"
	"strings"
)

// Markerless delete judging (2026-12-21). Some owned
// objects carry no plantable marker text — a Juice Shop
// basket item is the live example: bob's DELETE removed
// alice's basket item twice, proven by owner read-back,
// but verify-write's marker oracle cannot judge it.
//
// The proof shape here is composite object identity
// plus a surviving control, read through the owner's
// own list/object view:
//
//   - ObjectToken: a composite JSON fragment naming the
//     object in the owner pre-state (e.g.
//     `"BasketItem":{"id":12,"BasketId":14`), long and
//     digit-bearing enough not to collide;
//   - ControlToken: a sibling object fragment that must
//     survive in the post-state, proving the owner view
//     itself still works (session/list not broken);
//   - CONFIRMED only when pre has both, the write was
//     cleanly accepted (2xx, no refusal body), and post
//     has the control but not the object;
//   - systematic refusals and unattributed changes are
//     INCONCLUSIVE, mirroring JudgeWrite.
//
// This judges snapshots only. Orchestration (owned
// fresh objects, scope, second clean run with a fresh
// object) stays with the caller, exactly as JudgeWrite
// leaves canary enforcement to stateverify.
type MarkerlessDeleteInput struct {
	OwnerLabel   string
	AccessedAs   string
	ObjectToken  string
	ControlToken string
	PreStatus    int
	PreBody      string
	WriteStatus  int
	WriteBody    string
	PostStatus   int
	PostBody     string
}

func tokenPresent(body, token string) bool {
	strip := func(s string) string {
		return strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\n', '\r':
				return -1
			}
			return r
		}, s)
	}
	b, t := strip(body), strip(token)
	for from := 0; ; {
		idx := strings.Index(b[from:], t)
		if idx < 0 {
			return false
		}
		start := from + idx
		end := start + len(t)
		// Numeric boundary: a token ending in a digit
		// must not prefix-match a longer number
		// (BasketId:14 inside BasketId:145).
		if end < len(b) && t[len(t)-1] >= '0' && t[len(t)-1] <= '9' &&
			b[end] >= '0' && b[end] <= '9' {
			from = start + 1
			continue
		}
		if start > 0 && t[0] >= '0' && t[0] <= '9' &&
			b[start-1] >= '0' && b[start-1] <= '9' {
			from = start + 1
			continue
		}
		return true
	}
}

func strongObjectToken(token string) bool {
	token = strings.TrimSpace(token)
	if len(token) < 12 {
		return false
	}
	// Identity + scope binding: an explicit id field
	// and at least one more numeric field (owner /
	// basket / tenant id). A bare total/status fragment
	// proves nothing about whose object this is.
	lower := strings.ToLower(token)
	if !strings.Contains(lower, `"id":`) {
		return false
	}
	numericFields := 0
	for i := 0; i+1 < len(token); i++ {
		if token[i] == ':' && token[i+1] >= '0' && token[i+1] <= '9' {
			numericFields++
		}
	}
	return numericFields >= 2
}

func JudgeMarkerlessDelete(in MarkerlessDeleteInput) Decision {
	d := Decision{
		OwnerLabel: in.OwnerLabel, AccessedAs: in.AccessedAs,
		Class: ClassObjectDelete,
	}
	inconclusive := func(reason string) Decision {
		d.Verdict, d.Rule, d.Class = Inconclusive, RuleStateAmbiguous, ""
		d.Reason = reason
		return d
	}
	if !strongObjectToken(in.ObjectToken) || !strongObjectToken(in.ControlToken) {
		return inconclusive("object/control token too weak to prove identity (need composite fragment, 12+ chars with digits); refusing to judge")
	}
	if in.ObjectToken == in.ControlToken ||
		strings.Contains(in.ObjectToken, in.ControlToken) ||
		strings.Contains(in.ControlToken, in.ObjectToken) {
		return inconclusive("object and control tokens overlap; the control proves nothing")
	}
	if strings.TrimSpace(in.OwnerLabel) == "" ||
		strings.TrimSpace(in.AccessedAs) == "" ||
		strings.EqualFold(strings.TrimSpace(in.OwnerLabel), strings.TrimSpace(in.AccessedAs)) {
		return inconclusive("owner and accessed-as must be distinct named identities; a self-delete is not a finding")
	}
	for _, volatile := range []string{"updatedat", "updated_at", "timestamp", "etag", "version", "modified"} {
		if strings.Contains(strings.ToLower(in.ObjectToken), volatile) ||
			strings.Contains(strings.ToLower(in.ControlToken), volatile) {
			return inconclusive("token names a volatile field; its disappearance proves nothing")
		}
	}
	if in.PreStatus < 200 || in.PreStatus >= 300 ||
		tokenCount(in.PreBody, in.ObjectToken) != 1 ||
		tokenCount(in.PreBody, in.ControlToken) != 1 {
		d.Verdict, d.Rule, d.Class = Inconclusive, RuleNoPreState, ""
		d.Reason = "owner pre-state does not contain both the object and control tokens; plant fresh owned objects, no judgement"
		return d
	}
	if in.PostStatus < 200 || in.PostStatus >= 300 {
		return inconclusive(fmt.Sprintf("owner post-state status %d; list/session failure cannot be excluded", in.PostStatus))
	}
	if tokenCount(in.PostBody, in.ControlToken) != 1 {
		return inconclusive("control object missing from owner post-state; the owner view itself changed, delete is unattributed")
	}
	objectGone := !tokenPresent(in.PostBody, in.ObjectToken)
	writeClean := in.WriteStatus >= 200 && in.WriteStatus < 300 &&
		!writeRefusedBody(in.WriteBody) &&
		(strings.TrimSpace(in.WriteBody) == "" ||
			strings.HasPrefix(strings.TrimSpace(in.WriteBody), "{") ||
			strings.HasPrefix(strings.TrimSpace(in.WriteBody), "["))
	if objectGone && !writeClean {
		return inconclusive(fmt.Sprintf("object gone but write was not cleanly accepted (status %d); change is unattributed", in.WriteStatus))
	}
	if objectGone {
		d.Verdict, d.Rule = Confirmed, RuleStateDeleted
		d.Reason = fmt.Sprintf("%s's DELETE removed %s's owned object: object token absent from owner post-state, control token intact, write accepted (%d)",
			in.AccessedAs, in.OwnerLabel, in.WriteStatus)
		return d
	}
	if in.WriteStatus == 0 {
		return inconclusive("write leg has no status (transport failure); authorization never judged")
	}
	if in.WriteStatus == 401 || in.WriteStatus == 408 ||
		in.WriteStatus == 429 ||
		(in.WriteStatus >= 300 && in.WriteStatus < 400) ||
		in.WriteStatus >= 500 ||
		(in.WriteStatus != 0 && in.WriteStatus < 200) {
		return inconclusive(fmt.Sprintf("object intact but write answered %d; endpoint never judged authorization", in.WriteStatus))
	}
	d.Verdict, d.Rule, d.Class = NotConfirmed, RuleStateUnchanged, ""
	d.Reason = "object and control tokens both intact in owner post-state; delete was refused or no-op"
	return d
}

// CombineMarkerless mirrors ConfirmTwice for markerless
// delete decisions: reportable only when BOTH runs
// confirmed the same class; one confirmed + one
// inconclusive is an inconclusive candidate, class
// cleared (2026-12-21 reviewer: ConfirmTwice's
// marker-bound check must not silently govern these).
func CombineMarkerless(first, second Decision) Decision {
	if first.Verdict == Confirmed && second.Verdict == Confirmed &&
		first.Class == second.Class && first.Class != "" &&
		first.OwnerLabel == second.OwnerLabel &&
		first.AccessedAs == second.AccessedAs &&
		first.Rule == RuleStateDeleted && second.Rule == RuleStateDeleted {
		return Decision{
			Verdict: Confirmed, Class: first.Class,
			Rule: RuleStateDeleted, Reportable: true,
			OwnerLabel: first.OwnerLabel, AccessedAs: first.AccessedAs,
			Reproductions: 2,
			Reason:        "markerless delete confirmed on two clean runs with fresh objects; " + first.Reason,
		}
	}
	if first.Verdict == Confirmed || second.Verdict == Confirmed {
		return Decision{
			Verdict: Inconclusive,
			Reason:  "markerless delete confirmed once but not reproduced cleanly; candidate only, not reportable",
		}
	}
	if first.Verdict == NotConfirmed && second.Verdict == NotConfirmed {
		return Decision{Verdict: NotConfirmed, Rule: RuleStateUnchanged, OwnerLabel: first.OwnerLabel, AccessedAs: first.AccessedAs, Reason: first.Reason}
	}
	return Decision{Verdict: Inconclusive, Rule: RuleStateAmbiguous, OwnerLabel: first.OwnerLabel, AccessedAs: first.AccessedAs, Reason: first.Reason}
}

// TokenPresent is the exported token matcher for
// cleanup verification (same boundary rules as judging).
func TokenPresent(body, token string) bool { return tokenPresent(body, token) }

// tokenCount counts boundary-respecting occurrences.
func tokenCount(body, token string) int {
	n := 0
	rest := body
	for tokenPresent(rest, token) {
		n++
		idx := strings.Index(rest, strings.TrimSpace(token))
		if idx < 0 {
			break
		}
		rest = rest[idx+1:]
		if n > 10 {
			break
		}
	}
	return n
}
