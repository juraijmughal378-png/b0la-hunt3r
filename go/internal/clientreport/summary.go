package clientreport

import (
	"fmt"
	"strings"
)

// Executive-summary and fix-recommendation helpers,
// shared by the Markdown and HTML renderers so the two
// deliverables can never tell the client different
// stories. All lines are plain text; each renderer
// escapes them for its own format. Finding titles inside
// a line are operator text and are escaped with the line.
//
// Language discipline: a confirmed finding proves a
// capability with test identities and canary/disposable
// objects. It is not evidence that real user data was
// accessed, that the flaw was exploited in production, or
// that untested surface is safe — the summary says so on
// its face instead of letting a severity count imply it.

// classImpact is the plain-English capability a confirmed
// finding of each derived class proves.
var classImpact = map[string]string{
	"object_read":      "read another identity's private object",
	"object_write":     "modify another identity's private object",
	"object_delete":    "delete another identity's private object",
	"function_level":   "use a privileged function reserved for a higher-privilege role",
	"state_transition": "drive another identity's object through a state transition",
	"cache_leak":       "receive a cached copy of another identity's private object",
	"access_control":   "cross an access-control boundary the application was meant to enforce",
}

func impactFor(class string) string {
	if s, ok := classImpact[class]; ok {
		return s
	}
	return classImpact["access_control"]
}

// highestSeverity returns the gravest confirmed severity
// present, or "" when there are no findings.
func (r Report) highestSeverity() string {
	for _, sev := range severityOrder {
		if r.severityCounts()[sev] > 0 {
			return sev
		}
	}
	return ""
}

// executiveLines is the decision layer of the executive
// summary, after the confirmed-count paragraph and the
// severity/class tables: how bad, what it means, what to
// fix first, and what was not proven.
func (r Report) executiveLines() []string {
	if len(r.Findings) == 0 {
		lines := []string{
			"Highest confirmed severity: none. This is not a clean bill of health: " +
				"it means no supplied evidence met the confirmation bar, and surface " +
				"that was not exercised was not tested (see Limitations).",
		}
		rep, cand, inc, _, _ := r.matrixCounts()
		switch {
		case rep > 0:
			lines = append(lines, fmt.Sprintf(
				"Recommended next step: supply evidence packs for the %d reportable "+
					"matrix row(s) (or re-run them to a pack) before treating this "+
					"assessment as closed.", rep))
		case cand+inc > 0:
			lines = append(lines, fmt.Sprintf(
				"Recommended next step: resolve the %d candidate/inconclusive "+
					"check(s) with a clean confirming run before treating this "+
					"assessment as closed.", cand+inc))
		case len(r.Excluded) > 0:
			lines = append(lines,
				"Recommended next step: re-run the excluded non-confirmed pack(s) "+
					"under clean controls; a single or dirty-control run is a "+
					"candidate, not a closure.")
		default:
			lines = append(lines,
				"Recommended next step: widen coverage (more endpoints, methods, "+
					"roles and object types) before drawing any assurance conclusion.")
		}
		return lines
	}

	highest := r.highestSeverity()
	lines := []string{fmt.Sprintf(
		"Highest confirmed severity: %s (%d of %d confirmed finding(s) at that level).",
		highest, r.severityCounts()[highest], len(r.Findings))}

	// What it means: unique proven capabilities, in
	// finding (severity) order.
	seen := map[string]bool{}
	var caps []string
	for _, f := range r.Findings {
		if !seen[classOf(f)] {
			seen[classOf(f)] = true
			caps = append(caps, impactFor(classOf(f)))
		}
	}
	lines = append(lines, fmt.Sprintf(
		"What this means: with ordinary test identities, the second identity could %s. "+
			"That is a proven capability against test objects — not evidence that real "+
			"user data was accessed or that the flaw has been exploited in production.",
		strings.Join(caps, "; ")))

	// Fix first: severity order is the priority order.
	const maxListed = 5
	var order []string
	for i, f := range r.Findings {
		if i == maxListed {
			order = append(order, fmt.Sprintf("and %d more in Findings order",
				len(r.Findings)-maxListed))
			break
		}
		order = append(order, fmt.Sprintf("F%d %s (%s, %s)", i+1,
			f.Pack.Finding.Title, canonicalSeverity(f.Pack.Finding.Severity), classOf(f)))
	}
	lines = append(lines, "Fix first, in this order: "+strings.Join(order, "; ")+".")
	lines = append(lines,
		"Recommended decision: fix the confirmed finding(s) above, then retest each "+
			"one with its per-finding instructions (two identities, second clean run) "+
			"before closure. Candidates and inconclusive checks are triage, not "+
			"closure blockers and not confirmed issues.")
	return lines
}

// fixRecommendations is the standard fix pattern for a
// finding class. It complements — never replaces — the
// pack's own finding-specific remediation; renderers say
// the pack text governs if the two ever conflict.
func fixRecommendations(class string) []string {
	common := []string{
		"Enforce the check server-side on every request, in the data layer or a " +
			"shared authorization policy — not in the UI, and not by relying on " +
			"unguessable IDs.",
		"Log denied cross-identity attempts (identity, object type, outcome) " +
			"without logging private values, so probing is visible.",
		"Add a two-identity regression test (owner succeeds; second identity and " +
			"unauthenticated are refused) and run it in CI.",
	}
	var specific []string
	switch class {
	case "object_read":
		specific = []string{
			"Scope the lookup by owner/tenant (for example, fetch by id AND owner) " +
				"so a non-owned object is indistinguishable from a nonexistent one.",
			"Return 404 for a non-owned object, identical to the nonexistent-object " +
				"response; do not confirm the object exists.",
			"Apply the same policy to every read path for the object: detail, list, " +
				"search, export, batch and GraphQL node/aliased reads.",
		}
	case "object_write":
		specific = []string{
			"Scope the update by owner/tenant in the data layer and return 404 for " +
				"a non-owned object, identical to a nonexistent one.",
			"Derive ownership fields (owner/user/tenant ids) server-side; ignore or " +
				"reject client-supplied ownership values in the request body.",
			"Check the same policy on bulk/batch and GraphQL mutation paths, not " +
				"only the single-object endpoint.",
		}
	case "object_delete":
		specific = []string{
			"Scope the delete by owner/tenant in the data layer and return 404 for " +
				"a non-owned object, identical to a nonexistent one.",
			"Make soft-delete and hard-delete paths enforce the same policy, and " +
				"check bulk/batch delete endpoints too.",
			"Audit successful deletes so an unexpected deletion is attributable.",
		}
	case "function_level":
		specific = []string{
			"Require the privileged role server-side in middleware AND in the " +
				"handler (defence in depth); deny by default for every other role.",
			"Refuse low-privilege and unauthenticated callers (401/403/404) with no " +
				"privileged data or effect, while the admin identity still succeeds.",
			"Inventory sibling privileged functions (list, create, update, delete, " +
				"export) and apply the same role policy to each; test every role.",
		}
	case "state_transition":
		specific = []string{
			"Define the allowed transition table server-side and check, per " +
				"transition, that this actor may drive this object through it.",
			"Scope the object lookup by owner/tenant first; return 404 for a " +
				"non-owned object, identical to a nonexistent one.",
			"Reject out-of-order or repeated transitions idempotently instead of " +
				"applying them twice.",
		}
	case "cache_leak":
		specific = []string{
			"Mark authenticated private responses Cache-Control: private, no-store " +
				"and never serve them from a shared cache.",
			"If caching is required, key or vary the cache on the authorization " +
				"context so one identity's response can never be served to another.",
			"Purge already-cached private responses and verify with a fresh-conditions " +
				"replay under the second identity.",
		}
	default: // access_control and any future derived class
		specific = []string{
			"Scope the object/function access by owner, tenant or role in the data " +
				"layer and deny by default.",
			"Return 404 for a non-owned object (identical to nonexistent) or " +
				"401/403/404 for a privileged function.",
			"Apply the same policy to every sibling path (list, search, export, " +
				"batch, GraphQL) that reaches the same data or function.",
		}
	}
	return append(specific, common...)
}

// firstFixAction is the one-line priority-table entry for
// a finding: the first, class-specific recommendation.
func firstFixAction(f Finding) string {
	recs := fixRecommendations(f.Class)
	if len(recs) == 0 {
		return "-"
	}
	return recs[0]
}
