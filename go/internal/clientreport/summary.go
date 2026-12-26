package clientreport

import (
	"fmt"
	"regexp"
	"sort"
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

// classDisplay is the client-facing class name: plain
// English first, the stable machine code in parentheses
// so an engineer can still grep for it. Screen readers
// otherwise read "object_read" as one underscore word,
// and a non-technical reader should not need the code
// table to follow the executive summary. Unknown
// (hand-built) classes return as-is; callers escape.
var classDisplayNames = map[string]string{
	"object_read":      "Object read — BOLA (object_read)",
	"object_write":     "Object write — BOLA (object_write)",
	"object_delete":    "Object delete — BOLA (object_delete)",
	"function_level":   "Function-level — BFLA (function_level)",
	"state_transition": "State transition (state_transition)",
	"cache_leak":       "Cache leak (cache_leak)",
	"access_control":   "Access control (access_control)",
}

func classDisplay(class string) string {
	if s, ok := classDisplayNames[class]; ok {
		return s
	}
	return class
}

// matrixClassDisplay humanises a matrix row's class when
// it is a known code; unknown operator text passes
// through for the caller to escape, empty stays "-".
func matrixClassDisplay(class string) string {
	if knownClasses[class] {
		return classDisplay(class)
	}
	return dash(class)
}

func impactFor(class string) string {
	if s, ok := classImpact[class]; ok {
		return s
	}
	return classImpact["access_control"]
}

// highestSeverity returns the gravest recognised
// confirmed severity present, or "" when there are no
// findings or none carries a recognised severity
// (hand-built Report bypassing Build's contract check).
func (r Report) highestSeverity() string {
	for _, sev := range severityOrder {
		if r.severityCounts()[sev] > 0 {
			return sev
		}
	}
	return ""
}

// severityLabel is the executive-summary severity text:
// a recognised severity verbatim, anything else labelled
// unrecognised rather than echoed. Echoing operator
// severity text let a hand-built pack spoof a fix-first
// entry ("severe; F99 fake (critical") and a blank
// highest-severity line hid the finding's rank entirely
// (wave 16B).
func severityLabel(f Finding) string {
	sev := canonicalSeverity(f.Pack.Finding.Severity)
	if _, ok := severityRank[sev]; ok {
		return sev
	}
	return "unrecognised severity"
}

func (r Report) unrecognisedSeverityCount() int {
	n := 0
	for _, f := range r.Findings {
		if _, ok := severityRank[canonicalSeverity(f.Pack.Finding.Severity)]; !ok {
			n++
		}
	}
	return n
}

// priorityIndices orders findings for the decision
// layer: recognised severity first (critical to info),
// unrecognised last and flagged unranked in the highest
// line, stable within a rank. Build already sorts this
// way; a hand-built Report may not, and "fix first, in
// this order" must not quietly mean list order (wave
// 16B). F labels keep the Findings-section numbering.
func (r Report) priorityIndices() []int {
	idx := make([]int, len(r.Findings))
	for i := range idx {
		idx[i] = i
	}
	rank := func(i int) int {
		if v, ok := severityRank[canonicalSeverity(r.Findings[i].Pack.Finding.Severity)]; ok {
			return v
		}
		return len(severityOrder)
	}
	sort.SliceStable(idx, func(a, b int) bool { return rank(idx[a]) < rank(idx[b]) })
	return idx
}

// execLabelColonRe neutralises "label:" / "label="
// inside an executive-summary title. The title is
// scrubbed on its own first, but each renderer scrubs
// the composed line again: a surviving "authorization:"
// made the header redaction run to end of line and eat
// every fix-first entry after it (wave 16B).
var execLabelColonRe = regexp.MustCompile(`(?i)\b(authorization|cookie|api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|auth[-_ ]?token|token|password|passwd|pwd|client[-_ ]?secret|aws[-_ ]?secret[-_ ]?access[-_ ]?key|secret[-_ ]?key|secret|session[-_ ]?id|private[-_ ]?key)\s*[:=]`)

// execTitle renders a finding title for the fix-first
// list: scrubbed on its own (so a header/secret in it
// cannot redact past the title), whitespace folded,
// list separators and quote delimiters neutralised so
// the title cannot spoof another entry, truncated so
// the decision layer stays a summary (the full title is
// under Findings), and quoted so its boundaries are
// unambiguous. A trailing full stop is attached inside
// the quote so a title ending in a secret label word
// ("... password") cannot make whole-line scrubbing
// redact the severity that follows it.
func execTitle(title string) string {
	s := strings.Join(strings.Fields(scrub(title)), " ")
	s = strings.ReplaceAll(s, ";", ",")
	s = strings.NewReplacer("“", "'", "”", "'").Replace(s)
	s = execLabelColonRe.ReplaceAllString(s, "$1 -")
	if s == "" {
		return "(untitled finding)"
	}
	const maxRunes = 120
	if runes := []rune(s); len(runes) > maxRunes {
		s = strings.TrimSpace(string(runes[:maxRunes-1])) + "…"
	}
	s = strings.TrimRight(s, " :=")
	if s == "" {
		return "(untitled finding)"
	}
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "!") &&
		!strings.HasSuffix(s, "?") && !strings.HasSuffix(s, "…") {
		s += "."
	}
	return "“" + s + "”"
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
		// Every open bucket is named (wave 16B): the
		// previous first-match switch dropped candidate,
		// inconclusive, other/unclassified and excluded
		// triage whenever a reportable row existed, and
		// ignored other/unclassified rows entirely.
		rep, cand, inc, _, other := r.matrixCounts()
		var actions []string
		if rep > 0 {
			actions = append(actions, fmt.Sprintf(
				"supply evidence packs for the %d reportable matrix row(s) "+
					"(or re-run them to a pack)", rep))
		}
		if cand > 0 {
			actions = append(actions, fmt.Sprintf(
				"resolve the %d candidate check(s) with a clean confirming run", cand))
		}
		if inc > 0 {
			actions = append(actions, fmt.Sprintf(
				"resolve the %d inconclusive check(s) with a clean confirming run", inc))
		}
		if other > 0 {
			actions = append(actions, fmt.Sprintf(
				"resolve the %d other/unclassified check(s) "+
					"(indeterminate/error/unclassified verdicts) with a clean "+
					"confirming run", other))
		}
		if len(r.Excluded) > 0 {
			actions = append(actions, fmt.Sprintf(
				"re-run the %d excluded non-confirmed pack(s) under clean "+
					"controls (a single or dirty-control run is a candidate, "+
					"not a closure)", len(r.Excluded)))
		}
		switch {
		case len(actions) > 0:
			lines = append(lines, "Recommended next step: "+
				strings.Join(actions, "; ")+
				", before treating this assessment as closed.")
		case len(r.Matrix) > 0:
			lines = append(lines, fmt.Sprintf(
				"Recommended next step: no open triage in the %d supplied "+
					"matrix check(s); widen coverage (more endpoints, methods, "+
					"roles and object types) before drawing any assurance "+
					"conclusion.", len(r.Matrix)))
		default:
			lines = append(lines,
				"Recommended next step: widen coverage (more endpoints, methods, "+
					"roles and object types) before drawing any assurance conclusion.")
		}
		return lines
	}

	highest := r.highestSeverity()
	unranked := r.unrecognisedSeverityCount()
	var highestLine string
	if highest == "" {
		highestLine = fmt.Sprintf(
			"Highest confirmed severity: unrecognised (%d of %d confirmed "+
				"finding(s) carry a severity outside "+
				"critical|high|medium|low|info, so none can be ranked). "+
				"Treat them as unranked, not low: assign a recognised "+
				"severity before triage.",
			unranked, len(r.Findings))
	} else {
		highestLine = fmt.Sprintf(
			"Highest confirmed severity: %s (%d of %d confirmed finding(s) at that level).",
			highest, r.severityCounts()[highest], len(r.Findings))
		if unranked > 0 {
			highestLine += fmt.Sprintf(
				" %d finding(s) with unrecognised severity are unranked "+
					"(outside critical|high|medium|low|info) and are listed "+
					"after ranked findings in Fix first — assign a recognised "+
					"severity before triage.", unranked)
		}
	}
	lines := []string{highestLine}

	priority := r.priorityIndices()
	// What it means: unique proven capabilities, in
	// priority (severity) order.
	seen := map[string]bool{}
	var caps []string
	for _, i := range priority {
		f := r.Findings[i]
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

	// Fix first: priority order, original F labels.
	const maxListed = 5
	var order []string
	for n, i := range priority {
		if n == maxListed {
			order = append(order, fmt.Sprintf("and %d more in priority order (see Findings)",
				len(priority)-maxListed))
			break
		}
		f := r.Findings[i]
		order = append(order, fmt.Sprintf("F%d %s (%s, %s)", i+1,
			execTitle(f.Pack.Finding.Title), severityLabel(f),
			classDisplay(classOf(f))))
	}
	lines = append(lines, "Fix first, in this order: "+strings.Join(order, "; ")+".")
	lines = append(lines, r.stillOpenLine())
	lines = append(lines,
		"Recommended decision: fix the confirmed finding(s) above, then retest each "+
			"one with its per-finding instructions (two identities, second clean run) "+
			"before closure. Candidates and inconclusive checks are triage, not "+
			"closure blockers and not confirmed issues.")
	return lines
}

// stillOpenLine is the executive summary's "what was not
// proven" line when findings exist. Without it a client
// can read the confirmed count as the whole picture and
// miss candidate/inconclusive checks, reportable matrix
// rows with no pack, or excluded packs — and, when no
// matrix was supplied at all, miss that coverage is only
// the packs handed over. It never promotes any of those
// to findings; it counts them as open triage.
func (r Report) stillOpenLine() string {
	rep, cand, inc, _, other := r.matrixCounts()
	var open []string
	if gap := rep - len(r.Findings); gap > 0 {
		open = append(open, fmt.Sprintf(
			"%d reportable matrix row(s) with no evidence pack supplied (unproven "+
				"until their packs are supplied)", gap))
	}
	if cand > 0 {
		open = append(open, fmt.Sprintf("%d candidate check(s)", cand))
	}
	if inc > 0 {
		open = append(open, fmt.Sprintf("%d inconclusive check(s)", inc))
	}
	if other > 0 {
		open = append(open, fmt.Sprintf("%d other/unclassified check(s)", other))
	}
	if len(r.Excluded) > 0 {
		open = append(open, fmt.Sprintf(
			"%d non-confirmed pack(s) excluded from findings", len(r.Excluded)))
	}
	// Counts alone cannot prove a reportable row maps to
	// a supplied pack: correspondence is not recorded, so
	// rep <= findings must not read as "every reportable
	// row has its pack" (wave 16B).
	correspondence := ""
	if rep > 0 && rep <= len(r.Findings) {
		correspondence = " Row-to-pack correspondence is not recorded, so " +
			"the counts alone do not prove each reportable row maps to a " +
			"supplied pack."
	}
	if len(open) > 0 {
		return "Still open (not findings): " + strings.Join(open, "; ") +
			". These need a clean confirming run (and a pack) before they can be " +
			"reported as issues, and they are not closed by fixing the confirmed " +
			"finding(s) above." + correspondence
	}
	if len(r.Matrix) == 0 {
		return "Coverage note: no authorization matrix was supplied, so this summary " +
			"covers only the evidence pack(s) handed over. Endpoints, methods, roles " +
			"or object types not exercised were not tested; absence of more findings " +
			"here is not evidence they are safe."
	}
	return fmt.Sprintf(
		"Still open (not findings): none in the %d supplied matrix check(s) by count.%s "+
			"That covers only the checks run — surface not exercised was not tested.",
		len(r.Matrix), correspondence)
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
	recs := fixRecommendations(classOf(f))
	if len(recs) == 0 {
		return "-"
	}
	return recs[0]
}

// glossaryTerms is the plain-English word list printed
// near the end of every report (Lane G 2026-12-23). The
// report is handed to clients who may not be engineers:
// BOLA/BFLA, canary, oracle and SHA-256 were used from
// the executive summary onward with no expansion anywhere
// in the deliverable, so a non-technical reader had to
// guess or skip the proof story. One shared list feeds
// both renderers (glossaryMD and renderGlossaryHTML) so
// Markdown and HTML define the same words the same way.
// Definitions state only what this report's own method
// means by each term — no wider claim.
var glossaryTerms = [][2]string{
	{"Confirmed finding",
		"An issue proven with a planted marker or private value seen under a second identity, with controls clean, reproduced on a second clean run. Only confirmed findings are counted as findings."},
	{"Candidate / inconclusive check",
		"A check that looked wrong once, or whose controls were not clean. It is triage, not a finding, until a clean confirming run proves it."},
	{"BOLA (Broken Object Level Authorization)",
		"One identity could read, change or delete another identity's object (for example, a document or record) because the application did not check who owned it."},
	{"BFLA (Broken Function Level Authorization)",
		"A lower-privilege identity could use a function reserved for a higher-privilege role (for example, an admin export)."},
	{"Canary",
		"A test object planted by the owner identity carrying an unguessable marker. Seeing that marker under a second identity is the proof; the marker itself is never printed."},
	{"Oracle",
		"The fixed rule that decides confirmed or not from the proof (marker/private value, controls, second run). Status codes, response size or timing alone never confirm."},
	{"Evidence pack",
		"The replayable record behind a finding: redacted requests, hashes and a replay script with a credential placeholder, so a reviewer can re-check it offline."},
	{"SHA-256 hash",
		"A fingerprint of a value. The report prints fingerprints, never the raw marker, private value or credential, so proof can be matched without leaking it."},
	{"OWASP / CWE",
		"Public catalogues of weakness types. The codes next to a finding (for example API1:2023, CWE-639) are cross-references for engineers, not extra findings."},
}

// glossaryMD renders glossaryTerms for Markdown.
var glossaryMD = buildGlossaryMD()

func buildGlossaryMD() string {
	var b strings.Builder
	b.WriteString("## Words used in this report\n\n")
	for _, term := range glossaryTerms {
		fmt.Fprintf(&b, "- **%s:** %s\n", term[0], term[1])
	}
	b.WriteString("\n")
	return b.String()
}

// renderGlossaryHTML renders glossaryTerms for HTML as a
// definition list, so a screen reader announces each
// term with its definition.
func renderGlossaryHTML() string {
	var b strings.Builder
	b.WriteString("<section aria-labelledby=\"glossary-heading\">\n" +
		"<h2 id=\"glossary-heading\">Words used in this report</h2>\n<dl>\n")
	for _, term := range glossaryTerms {
		fmt.Fprintf(&b, "<dt><strong>%s</strong></dt>\n<dd>%s</dd>\n",
			esc(term[0]), esc(term[1]))
	}
	b.WriteString("</dl>\n</section>\n")
	return b.String()
}
