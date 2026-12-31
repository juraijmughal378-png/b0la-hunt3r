// Package reportlint is a deterministic quality gate over a
// client report document. It does not aggregate evidence
// (that is internal/clientreport) and does not build proof
// packs (that is internal/evidence): it checks a finished
// report shape against the commercial bar before delivery —
// every CONFIRMED finding carries deterministic proof
// (canary/private-value proof, a second clean run, an
// unauthenticated control, replayable evidence references)
// and a fix recommendation, counts agree with the finding
// list, and no placeholder text or secret-shaped string
// ships to a client.
//
// Pure and offline: same input, same sorted issues; no
// network or clock; inputs are never mutated. Secret-shaped
// matches are reported by redacted location only — the
// matched value is never echoed into an issue message.
// The same discipline covers placeholder matches (a
// "[insert ...]" span can contain a pasted secret) and
// unrecognised enum/endpoint values, which are free text
// in the input and may carry tokens or terminal escapes.
package reportlint

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// IssueSeverity ranks a lint issue. Errors block delivery
// (Pass reports false); warnings should be reviewed but do
// not block.
type IssueSeverity string

const (
	SeverityError   IssueSeverity = "error"
	SeverityWarning IssueSeverity = "warning"
)

// Issue codes. Stable strings: callers and tests may match
// on them, so do not rename casually.
const (
	CodeMissingTitle       = "missing_title"
	CodeEmptyReportClaims  = "empty_report_claims_findings"
	CodeNoFindings         = "no_findings"
	CodeCountsMismatch     = "counts_mismatch"
	CodeDuplicateFindingID = "duplicate_finding_id"
	CodeDuplicateEndpoint  = "duplicate_endpoint_class"
	CodeMissingFindingID   = "missing_finding_id"
	// Lane G 2026-12-23: a finding with no title (or no
	// class) shipped clean; the client deliverable's
	// finding list and severity-consistency checks both
	// key off those fields.
	CodeMissingFindingTitle  = "missing_finding_title"
	CodeMissingFindingClass  = "missing_finding_class"
	CodeMissingEndpoint      = "missing_endpoint"
	CodeMissingIdentities    = "missing_identities"
	CodeSameIdentity         = "owner_equals_attacker"
	CodeMissingCanaryProof   = "missing_canary_proof"
	CodeMissingSecondRun     = "missing_second_clean_run"
	CodeMissingUnauthControl = "missing_unauthenticated_control"
	CodeMissingEvidenceRefs  = "missing_evidence_refs"
	CodeMissingFix           = "missing_fix_recommendation"
	CodeWeakFix              = "weak_fix_recommendation"
	CodeSharedByDesign       = "shared_by_design_confirmed"
	CodeSeverityInconsistent = "severity_inconsistent"
	CodeUnknownSeverity      = "unknown_severity"
	CodeUnknownVerdict       = "unknown_verdict"
	// Lane BD 2026-12-24: a finding carrying the oracle
	// rule beside the opposite verdict is a relabelled
	// record (binding downgrade / refusal shipped as
	// CONFIRMED, or a confirming rule buried). The known
	// rule sets are shared with pack validation via
	// proofcontract so this surface cannot drift.
	CodeNonConfirmingRuleConfirmed = "non_confirming_rule_confirmed"
	CodeConfirmingRuleNotConfirmed = "confirming_rule_not_confirmed"
	CodeMissingTaxonomyFamily      = "missing_taxonomy_family"
	// Wave3 lane C: a family label contradicting the
	// finding class (function_level under API1/BOLA,
	// object access under API5/BFLA) shipped clean.
	CodeTaxonomyFamilyMismatch = "taxonomy_family_mismatch"
	CodePlaceholderText        = "placeholder_text"
	CodeSecretShaped           = "secret_shaped_string"
	CodeBlankEvidenceRef       = "blank_evidence_ref"
	CodeMalformedEndpoint      = "malformed_endpoint"
	// Wave12B 2026-12-22: terminal/log injection and
	// bidi-override content shipped clean in every field.
	CodeControlCharacters = "control_or_format_characters"
	// Review 2026-12-26: downgrade classes shipped
	// CONFIRMED, cleanup-unverified state-changing
	// findings, and missing/overclaimed integrity
	// labelling had no gate codes (the last two no
	// input fields at all).
	CodeNonReportableClassConfirmed = "non_reportable_class_confirmed"
	CodeCleanupNotVerified          = "cleanup_not_verified"
	CodeMissingIntegrityLabel       = "missing_integrity_label"
	CodeAuthenticityOverclaim       = "authenticity_overclaim"
)

// Finding mirrors the report fields the gate needs. It is a
// plain input shape, deliberately decoupled from
// clientreport/evidence internals so a report produced by
// any path can be linted.
type Finding struct {
	ID       string
	Title    string
	Class    string // e.g. object_read, object_write, object_delete, function_level
	Action   string // optional: read, write, delete, ... derived from Class when empty
	Verdict  string // CONFIRMED, NOT_CONFIRMED, INCONCLUSIVE, CANDIDATE
	Rule     string // optional oracle rule name, e.g. canary_marker_match
	Severity string // critical, high, medium, low, info
	Endpoint string

	OwnerIdentity    string
	AttackerIdentity string

	// Proof elements. A CONFIRMED finding needs all of them.
	CanaryProof          bool // canary / private-value proof observed cross-identity
	SecondCleanRun       bool // reproduced on a second clean run
	UnauthenticatedCtrl  bool // unauthenticated control did not return the data
	EvidenceRefs         []string
	FixRecommendation    string
	TaxonomyFamily       string // e.g. OWASP API1:2023 BOLA family label
	SharedByDesign       bool
	AnalystDowngradeNote string
	// CleanupVerified, when non-nil, is the recorded
	// cleanup state of a state-changing finding: false
	// is flagged on the finding (the test object may
	// not have been restored). Nil means the caller did
	// not supply it to the gate and nothing is invented.
	CleanupVerified *bool
	// IntegrityLabel, when non-nil, is the pack
	// integrity/authenticity label the report carries
	// for this finding. A supplied-but-empty label
	// warns; a label claiming a verified signature or
	// verified authenticity errors (no key reaches
	// this gate). Nil means not supplied.
	IntegrityLabel *string

	Description string // free text, scanned for placeholders/secrets
}

// SummaryClaim is what the report's summary asserts. Nil
// pointers / empty map mean "not claimed" and are not
// checked; a claimed value must match the finding list.
type SummaryClaim struct {
	TotalFindings     *int
	ConfirmedFindings *int
	BySeverity        map[string]int
}

// Document is one client report to gate.
type Document struct {
	Title            string
	Client           string
	ExecutiveSummary string
	Body             string // any other free report text
	Summary          SummaryClaim
	Findings         []Finding
}

// Issue is one lint finding about the report.
type Issue struct {
	Severity  IssueSeverity
	Code      string
	FindingID string // empty for document-level issues
	Message   string
}

// Summary counts issues by severity.
type Summary struct {
	Errors   int
	Warnings int
	Total    int
	Findings int // findings examined
}

// Result is the gate outcome: issues sorted by severity
// (errors first), then code, finding id and message.
type Result struct {
	Issues  []Issue
	Summary Summary
}

// Pass reports whether the report may ship: no errors.
// Warnings do not block. Wave12B 2026-12-22: a hand-built
// Result whose Summary was never filled in passed with an
// error issue sitting in Issues, so the issue list itself
// is checked too, not only the cached count.
func (r Result) Pass() bool {
	if r.Summary.Errors > 0 {
		return false
	}
	for _, is := range r.Issues {
		// Review 2026-12-26: a disguised severity
		// ("error<ZWSP>", fullwidth) is the same error
		// on the printed page and must not pass.
		if strings.ToLower(strings.TrimSpace(
			normalizeForScan(string(is.Severity)))) ==
			string(SeverityError) {
			return false
		}
	}
	return true
}

// HasCode reports whether any issue carries code.
func (r Result) HasCode(code string) bool {
	for _, is := range r.Issues {
		if is.Code == code {
			return true
		}
	}
	return false
}

var severityRank = map[string]int{
	"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
}

var knownVerdicts = map[string]bool{
	"CONFIRMED": true, "NOT_CONFIRMED": true,
	"INCONCLUSIVE": true, "CANDIDATE": true,
}

// Lint runs every rule over doc and returns sorted issues.
// doc is not mutated.
func Lint(doc Document) Result {
	var issues []Issue
	add := func(sev IssueSeverity, code, findingID, format string, args ...any) {
		issues = append(issues, Issue{
			Severity: sev, Code: code, FindingID: findingID,
			Message: fmt.Sprintf(format, args...),
		})
	}

	if visibleText(doc.Title) == "" {
		add(SeverityError, CodeMissingTitle, "", "report title is empty")
	}

	confirmed := 0
	bySeverity := map[string]int{}
	for _, f := range doc.Findings {
		if verdictOf(f) == "CONFIRMED" {
			confirmed++
		}
		if sev, ok := canonicalSeverity(f.Severity); ok {
			bySeverity[sev]++
		}
	}

	// Empty report / counts agreement.
	claimed := claimedTotal(doc.Summary)
	if len(doc.Findings) == 0 {
		if claimed > 0 {
			add(SeverityError, CodeEmptyReportClaims, "",
				"report claims %d finding(s) in its summary but lists none", claimed)
		} else {
			add(SeverityWarning, CodeNoFindings, "",
				"report lists no findings; confirm a clean result is intended")
		}
	}
	if doc.Summary.TotalFindings != nil && *doc.Summary.TotalFindings != len(doc.Findings) {
		add(SeverityError, CodeCountsMismatch, "",
			"summary claims %d total finding(s) but %d are listed",
			*doc.Summary.TotalFindings, len(doc.Findings))
	}
	if doc.Summary.ConfirmedFindings != nil && *doc.Summary.ConfirmedFindings != confirmed {
		add(SeverityError, CodeCountsMismatch, "",
			"summary claims %d confirmed finding(s) but %d are listed as CONFIRMED",
			*doc.Summary.ConfirmedFindings, confirmed)
	}
	// Wave12B 2026-12-22: aggregate the claimed breakdown
	// by canonical severity before comparing. Comparing
	// each raw key separately let {"high":1,"HIGH":1}
	// pass against one listed finding while the summary
	// breakdown summed to two.
	claimedBySeverity := map[string]int{}
	for _, sev := range sortedKeys(doc.Summary.BySeverity) {
		// Lane G 2026-12-23: a negative claim cancelled a
		// positive one in the canonical aggregate
		// ({"high":2,"HIGH":-1} passed against one listed
		// finding). Counts cannot be negative.
		if doc.Summary.BySeverity[sev] < 0 {
			add(SeverityError, CodeCountsMismatch, "",
				"summary severity breakdown contains a negative count")
			continue
		}
		canon, ok := canonicalSeverity(sev)
		if !ok {
			add(SeverityError, CodeCountsMismatch, "",
				"summary counts an unknown severity [value redacted]")
			continue
		}
		// Saturating add (lane Y 2026-12-29b): three
		// case spellings carrying MaxInt, MaxInt, 3
		// wrapped the aggregate to exactly the listed
		// count and passed the gate.
		claimedBySeverity[canon] = saturatingAdd(
			claimedBySeverity[canon], doc.Summary.BySeverity[sev])
	}
	for _, sev := range sortedKeys(claimedBySeverity) {
		if want := claimedBySeverity[sev]; want != bySeverity[sev] {
			add(SeverityError, CodeCountsMismatch, "",
				"summary claims %d %s finding(s) but %d are listed",
				want, sev, bySeverity[sev])
		}
	}
	// A severity present in findings but absent from a
	// non-empty claimed breakdown is also a mismatch.
	if len(doc.Summary.BySeverity) > 0 {
		for _, sev := range sortedKeys(bySeverity) {
			if _, ok := claimedBySeverity[sev]; !ok {
				add(SeverityError, CodeCountsMismatch, "",
					"summary severity breakdown omits %d listed %s finding(s)",
					bySeverity[sev], sev)
			}
		}
	}

	// Prose confirmed-count claims must agree with the
	// list (review 2026-12-26).
	lintProseCounts(doc, confirmed, add)

	// Duplicates.
	seenID := map[string]int{}
	seenEndpoint := map[string]string{} // key -> first finding id (reportable form)
	for _, f := range doc.Findings {
		id := strings.TrimSpace(f.ID)
		// A secret/placeholder-shaped id is never republished
		// in an issue (review R6, 2026-12-22): the raw value
		// keys the duplicate maps, the redacted form is what
		// issues carry.
		displayID := reportableFindingID(id)
		if visibleText(id) != "" {
			// Wave12B: ids differing only by invisible
			// format characters are the same id on the
			// printed page, so they key the duplicate map
			// in stripped form. Review 2026-12-26:
			// fullwidth/homoglyph spellings fold too
			// ("Ｆ-００１" duplicates "F-001").
			key := normalizeForScan(id)
			seenID[key]++
			if seenID[key] == 2 {
				add(SeverityError, CodeDuplicateFindingID, displayID,
					"finding id %q is used more than once", displayID)
			}
		}
		ep := normaliseEndpoint(f.Endpoint)
		if ep != "" {
			key := ep + "\x00" + foldIdentRule(f.Class)
			if first, dup := seenEndpoint[key]; dup {
				add(SeverityWarning, CodeDuplicateEndpoint, displayID,
					"endpoint+class duplicates finding %q; merge or justify separately", first)
			} else {
				seenEndpoint[key] = displayID
			}
		}
	}

	// Per-finding rules.
	for _, f := range doc.Findings {
		lintFinding(f, add)
	}

	// Placeholder / secret scan over every text field.
	scanText(add, "", "title", doc.Title)
	scanText(add, "", "client", doc.Client)
	scanText(add, "", "executive_summary", doc.ExecutiveSummary)
	scanText(add, "", "body", doc.Body)
	// Summary severity keys are free text too (review3
	// 2026-12-22): a secret pasted as a by_severity key
	// was neither scanned nor flagged — the counts check
	// redacts it, but the gate must still error on it.
	// The key itself is never named, only the field.
	for sev := range doc.Summary.BySeverity {
		scanText(add, "", "summary.by_severity", sev)
	}
	for _, f := range doc.Findings {
		id := reportableFindingID(strings.TrimSpace(f.ID))
		// The id itself is scanned (review R6): a secret or
		// placeholder used as the identifier must error, and
		// the location carries only the reportable form.
		scanText(add, id, "id", f.ID)
		scanText(add, id, "title", f.Title)
		// Verdict/severity are free strings in the input
		// (review3 2026-12-22): unknown values are
		// redacted in messages, but a secret pasted there
		// shipped unscanned, same hole class/action had.
		scanText(add, id, "verdict", f.Verdict)
		scanText(add, id, "rule", f.Rule)
		scanText(add, id, "severity", f.Severity)
		// Class/Action are free strings in the input, not
		// enums the type system enforces: a secret pasted
		// there shipped unscanned before the 2026-12-22
		// review.
		scanText(add, id, "class", f.Class)
		scanText(add, id, "action", f.Action)
		scanText(add, id, "endpoint", f.Endpoint)
		scanText(add, id, "owner_identity", f.OwnerIdentity)
		scanText(add, id, "attacker_identity", f.AttackerIdentity)
		scanText(add, id, "fix_recommendation", f.FixRecommendation)
		scanText(add, id, "taxonomy_family", f.TaxonomyFamily)
		scanText(add, id, "analyst_downgrade_note", f.AnalystDowngradeNote)
		if f.IntegrityLabel != nil {
			scanText(add, id, "integrity_label", *f.IntegrityLabel)
		}
		scanText(add, id, "description", f.Description)
		for i, ref := range f.EvidenceRefs {
			scanText(add, id, fmt.Sprintf("evidence_refs[%d]", i), ref)
		}
	}

	sort.SliceStable(issues, func(i, j int) bool {
		a, b := issues[i], issues[j]
		if a.Severity != b.Severity {
			return a.Severity == SeverityError
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.FindingID != b.FindingID {
			return a.FindingID < b.FindingID
		}
		return a.Message < b.Message
	})

	res := Result{Issues: issues}
	res.Summary.Findings = len(doc.Findings)
	for _, is := range issues {
		res.Summary.Total++
		if is.Severity == SeverityError {
			res.Summary.Errors++
		} else {
			res.Summary.Warnings++
		}
	}
	return res
}

type addFunc func(sev IssueSeverity, code, findingID, format string, args ...any)

func lintFinding(f Finding, add addFunc) {
	id := reportableFindingID(strings.TrimSpace(f.ID))
	verdict := verdictOf(f)
	isConfirmed := verdict == "CONFIRMED"

	if visibleText(f.ID) == "" {
		add(SeverityError, CodeMissingFindingID, "", "finding has no id")
	}
	if visibleText(f.Title) == "" {
		sevFor := SeverityWarning
		if isConfirmed {
			sevFor = SeverityError
		}
		add(sevFor, CodeMissingFindingTitle, id, "finding has no title")
	}
	if visibleText(f.Class) == "" && isConfirmed {
		add(SeverityWarning, CodeMissingFindingClass, id,
			"CONFIRMED finding has no class; severity consistency cannot be checked")
	}
	if !knownVerdicts[verdict] {
		add(SeverityError, CodeUnknownVerdict, id,
			"verdict is not a recognised verdict [value redacted]")
	}
	// Lane BD 2026-12-24: known oracle rule beside the
	// opposite verdict is a relabelled record. Unknown
	// free-text rules bind nothing (legacy reports).
	rule := ""
	for _, variant := range foldIdentRuleVariants(f.Rule) {
		if proofcontract.IsNonConfirmingRule(variant) ||
			proofcontract.IsConfirmingRule(variant) {
			rule = variant
			break
		}
	}
	if rule != "" {
		switch {
		case isConfirmed && proofcontract.IsNonConfirmingRule(rule):
			add(SeverityError, CodeNonConfirmingRuleConfirmed, id,
				"CONFIRMED finding carries non-confirming oracle rule %s; "+
					"the oracle downgraded or refused this access", rule)
		case !isConfirmed && knownVerdicts[verdict] &&
			proofcontract.IsConfirmingRule(rule):
			add(SeverityError, CodeConfirmingRuleNotConfirmed, id,
				"%s finding carries confirming oracle rule %s; "+
					"the verdict and the rule contradict each other",
				verdict, rule)
		}
	}
	sev, sevOK := canonicalSeverity(f.Severity)
	if strings.TrimSpace(f.Severity) != "" && !sevOK {
		add(SeverityError, CodeUnknownSeverity, id,
			"severity is not critical/high/medium/low/info [value redacted]")
	}
	if strings.TrimSpace(f.Severity) == "" {
		sevFor := SeverityWarning
		if isConfirmed {
			sevFor = SeverityError
		}
		add(sevFor, CodeUnknownSeverity, id, "severity is empty")
	}

	if visibleText(f.Endpoint) == "" {
		sevFor := SeverityWarning
		if isConfirmed {
			sevFor = SeverityError
		}
		add(sevFor, CodeMissingEndpoint, id, "endpoint is empty")
	} else if ep := strings.TrimSpace(f.Endpoint); malformedEndpoint(ep) {
		// Lane G 2026-12-23: a missing endpoint on a
		// CONFIRMED finding already errors; a garbage
		// one ("not a url") only warned and shipped.
		sevFor := SeverityWarning
		if isConfirmed {
			sevFor = SeverityError
		}
		add(sevFor, CodeMalformedEndpoint, id,
			"endpoint is neither a path nor an http(s) URL [value redacted]")
	}

	owner := visibleText(f.OwnerIdentity)
	attacker := visibleText(f.AttackerIdentity)
	if isConfirmed {
		if owner == "" || attacker == "" {
			add(SeverityError, CodeMissingIdentities, id,
				"CONFIRMED finding must name owner and attacker identities")
		} else if foldIdentity(owner) == foldIdentity(attacker) {
			// Wave12B: "user-a" vs "user-a<ZWSP>" is the
			// same identity on the printed page.
			add(SeverityError, CodeSameIdentity, id,
				"owner and attacker identities are the same; no cross-identity proof")
		}
		// Deterministic proof elements: no finding ships
		// CONFIRMED without every one of them.
		if !f.CanaryProof {
			add(SeverityError, CodeMissingCanaryProof, id,
				"CONFIRMED finding has no canary/private-value proof")
		}
		if !f.SecondCleanRun {
			add(SeverityError, CodeMissingSecondRun, id,
				"CONFIRMED finding was not reproduced on a second clean run")
		}
		if !f.UnauthenticatedCtrl {
			add(SeverityError, CodeMissingUnauthControl, id,
				"CONFIRMED finding has no unauthenticated control")
		}
		if !hasUsableRef(f.EvidenceRefs) {
			add(SeverityError, CodeMissingEvidenceRefs, id,
				"CONFIRMED finding has no replayable evidence reference")
		}
		if visibleText(f.FixRecommendation) == "" {
			add(SeverityError, CodeMissingFix, id,
				"CONFIRMED finding has no fix recommendation")
		} else if weakFixText(f.FixRecommendation) || classAwareWeakFix(f) {
			add(SeverityWarning, CodeWeakFix, id,
				"fix recommendation is too short or does not address the authorisation check for this finding class")
		}
		if f.SharedByDesign && visibleText(f.AnalystDowngradeNote) == "" {
			add(SeverityError, CodeSharedByDesign, id,
				"shared-by-design resource is CONFIRMED without an analyst downgrade note")
		}
		if visibleText(f.TaxonomyFamily) == "" {
			add(SeverityWarning, CodeMissingTaxonomyFamily, id,
				"CONFIRMED finding has no taxonomy family")
		} else if taxonomyFamilyMismatch(f) {
			add(SeverityWarning, CodeTaxonomyFamilyMismatch, id,
				"taxonomy family contradicts the finding class "+
					"(object-level vs function-level); the printed "+
					"mapping must match the proven check")
		}
		// Review 2026-12-26: the oracle downgrades
		// cache-leak / field-stripped reads; shipping
		// one CONFIRMED (however the class is spelled)
		// is the relabel every other surface demotes.
		if class := foldIdentRule(f.Class); class == "cache_leak" ||
			class == "field_stripped_read" {
			add(SeverityError, CodeNonReportableClassConfirmed, id,
				"CONFIRMED finding carries downgrade class %s; "+
					"the oracle never reports it as a finding", class)
		}
	}
	// Review 2026-12-28b: cleanup and integrity labelling
	// gate every verdict, not only CONFIRMED — an
	// unrestored test object and a verified-signature
	// claim are unsafe/false beside a candidate too.
	if f.CleanupVerified != nil && !*f.CleanupVerified {
		add(SeverityWarning, CodeCleanupNotVerified, id,
			"cleanup was not verified for this finding; the test "+
				"object may not have been restored — verify or "+
				"restore it before handing the target back")
	}
	if f.IntegrityLabel != nil {
		if visibleText(*f.IntegrityLabel) == "" {
			add(SeverityWarning, CodeMissingIntegrityLabel, id,
				"finding carries an empty pack "+
					"integrity/authenticity label")
		} else if integrityOverclaim(*f.IntegrityLabel) {
			add(SeverityError, CodeAuthenticityOverclaim, id,
				"integrity label claims a verified signature or "+
					"verified authenticity; no key reaches this "+
					"gate, so neither can be claimed")
		}
	}
	for _, ref := range f.EvidenceRefs {
		if strings.TrimSpace(ref) == "" {
			add(SeverityWarning, CodeBlankEvidenceRef, id,
				"evidence reference list contains a blank entry")
			break
		}
	}

	// Severity vs class/action consistency (warning: an
	// analyst may have context, but must look).
	if sevOK {
		action := actionOf(f)
		switch {
		case action == "delete" && (sev == "info" || sev == "low"):
			add(SeverityWarning, CodeSeverityInconsistent, id,
				"delete finding rated %s; destructive access is rarely below medium", sev)
		case action == "write" && sev == "info":
			add(SeverityWarning, CodeSeverityInconsistent, id,
				"write finding rated info; state-changing access is rarely informational")
		case action == "function" && sev == "info":
			add(SeverityWarning, CodeSeverityInconsistent, id,
				"function-level finding rated info; privileged-function access is rarely informational")
		case isConfirmed && sev == "info" && action != "read":
			add(SeverityWarning, CodeSeverityInconsistent, id,
				"CONFIRMED %s finding rated info", action)
		}
		if !isConfirmed && verdict != "" && knownVerdicts[verdict] && sev == "critical" {
			add(SeverityWarning, CodeSeverityInconsistent, id,
				"non-confirmed finding (%s) rated critical; severity should follow proof", verdict)
		}
		// Lane J 2026-12-31: a severity claim in the
		// finding's own title/description ("Critical: …",
		// "[High] …", "severity is high") that disagrees
		// with the rated severity — the printed page and
		// the severity table must not contradict.
		for _, claim := range severityClaims(f.Title, f.Description) {
			if claim != sev {
				add(SeverityWarning, CodeSeverityInconsistent, id,
					"finding text claims %s severity but is rated %s", claim, sev)
				break
			}
		}
	}
}

var (
	severityTitleClaimRe = regexp.MustCompile(
		`(?i)^\s*(?:\[(critical|high|medium|low|info)\]|` +
			`(critical|high|medium|low|info)\s*[:\x{2014}])`)
	severityTextClaimRe = regexp.MustCompile(
		`(?i)\bseverity\s*(?:is|:|=)\s*(critical|high|medium|low|info)\b`)
)

// severityClaims extracts the narrow severity claims a
// finding's title/description can make. Prose uses
// ("high-level overview", "criticality") do not match:
// the title form needs a bracket or colon/em-dash, the
// text form needs the word "severity" itself.
func severityClaims(title, description string) []string {
	var claims []string
	if m := severityTitleClaimRe.FindStringSubmatch(
		normalizeForScan(title)); m != nil {
		claim := m[1]
		if claim == "" {
			claim = m[2]
		}
		claims = append(claims, strings.ToLower(claim))
	}
	for _, text := range []string{title, description} {
		for _, m := range severityTextClaimRe.FindAllStringSubmatch(
			normalizeForScan(text), -1) {
			claims = append(claims, strings.ToLower(m[1]))
		}
	}
	return claims
}

func verdictOf(f Finding) string {
	v := strings.ToUpper(strings.TrimSpace(f.Verdict))
	v = strings.ReplaceAll(v, "-", "_")
	v = strings.ReplaceAll(v, " ", "_")
	return v
}

func canonicalSeverity(s string) (string, bool) {
	sev := strings.ToLower(strings.TrimSpace(s))
	if sev == "informational" {
		sev = "info"
	}
	_, ok := severityRank[sev]
	return sev, ok
}

// actionOf derives read/write/delete/function from
// Action and Class, taking the MORE severe of the two
// (wave3 lane C): Action may refine a class upward
// (object_read proven by a delete verb), but a
// downgrading Action ("read" beside object_delete)
// must not bypass the severity/fix consistency checks
// the class alone would trigger.
func actionOf(f Finding) string {
	rank := map[string]int{
		"other": 0, "read": 1, "write": 2, "function": 2, "delete": 3,
	}
	fromAction := deriveAction(strings.ToLower(normalizeForScan(f.Action)), true)
	fromClass := deriveAction(strings.ToLower(normalizeForScan(f.Class)), false)
	if rank[fromClass] > rank[fromAction] {
		return fromClass
	}
	if fromAction != "other" {
		return fromAction
	}
	return fromClass
}

func deriveAction(s string, isAction bool) string {
	switch {
	case strings.Contains(s, "delete") || strings.Contains(s, "destroy"):
		return "delete"
	case strings.Contains(s, "write") || strings.Contains(s, "state_transition") ||
		isAction && (strings.Contains(s, "update") ||
			strings.Contains(s, "create") || strings.Contains(s, "modify")):
		return "write"
	case strings.Contains(s, "function") ||
		isAction && strings.Contains(s, "admin"):
		return "function"
	case strings.Contains(s, "read") || strings.Contains(s, "cache_leak") ||
		isAction && strings.Contains(s, "view"):
		return "read"
	default:
		return "other"
	}
}

// taxonomyFamilyMismatch reports a clear object-level
// vs function-level contradiction between the class
// and the family label. Unrecognised family spellings
// bind nothing (legacy labels stay allowed).
func taxonomyFamilyMismatch(f Finding) bool {
	family := strings.ToLower(normalizeForScan(f.TaxonomyFamily))
	class := strings.ToLower(normalizeForScan(f.Class))
	functionClass := strings.Contains(class, "function")
	objectClass := strings.Contains(class, "object") ||
		strings.Contains(class, "cache_leak") ||
		strings.Contains(class, "field_stripped") ||
		strings.Contains(class, "state_transition")
	// API codes bind as whole numbers: API10 contains
	// "api1" but is not the BOLA family.
	functionFamily := containsAPICode(family, "api5") ||
		strings.Contains(family, "bfla") ||
		strings.Contains(family, "function level") ||
		strings.Contains(family, "function-level")
	objectFamily := containsAPICode(family, "api1") ||
		strings.Contains(family, "bola") ||
		strings.Contains(family, "object level") ||
		strings.Contains(family, "object-level")
	return functionClass && objectFamily && !functionFamily ||
		objectClass && functionFamily && !objectFamily
}

func containsAPICode(family, code string) bool {
	for i := 0; i+len(code) <= len(family); i++ {
		if family[i:i+len(code)] != code {
			continue
		}
		if i+len(code) == len(family) ||
			family[i+len(code)] < '0' || family[i+len(code)] > '9' {
			return true
		}
	}
	return false
}

// weakFixText reports whether a fix recommendation is
// too short or content-free to be actionable (lane G
// 2026-12-23: twenty repeated characters passed the old
// length-only check with no warning).
func weakFixText(s string) bool {
	s = visibleText(s)
	if utf8.RuneCountInString(s) < 20 {
		return true
	}
	if !strings.Contains(s, " ") {
		return true // one token is not a recommendation
	}
	seen := map[rune]bool{}
	for _, r := range s {
		seen[r] = true
	}
	return len(seen) <= 3
}

func hasUsableRef(refs []string) bool {
	for _, r := range refs {
		// Lane G 2026-12-23: "n/a" / "none" / "-" as the
		// sole reference is the absence of evidence
		// wearing a non-empty string. Review
		// 2026-12-26: disguised spellings ("Ｎ／Ａ",
		// "n<ZWSP>a", "none.", "evidence pending")
		// fold to the same absence.
		if absentEvidenceRef(r) {
			continue
		}
		return true
	}
	return false
}

// saturatingAdd adds two non-negative counts without
// wrapping: an overflowing claim stays huge (and so
// mismatches any real finding list) instead of wrapping
// onto a small listed count.
func saturatingAdd(a, b int) int {
	if a > math.MaxInt-b {
		return math.MaxInt
	}
	return a + b
}

func claimedTotal(s SummaryClaim) int {
	n := 0
	if s.TotalFindings != nil && *s.TotalFindings > n {
		n = *s.TotalFindings
	}
	if s.ConfirmedFindings != nil && *s.ConfirmedFindings > n {
		n = *s.ConfirmedFindings
	}
	sum := 0
	for _, v := range s.BySeverity {
		if v > 0 {
			sum = saturatingAdd(sum, v)
		}
	}
	if sum > n {
		n = sum
	}
	return n
}

// malformedEndpoint reports whether an endpoint is neither
// a plain path nor an http(s) URL. Wave12B 2026-12-22: a
// protocol-relative "//host/path" (or "/\host") passed as a
// path, raw whitespace/backslashes passed anywhere, and a
// legitimate "HTTPS://" scheme was warned on.
func malformedEndpoint(ep string) bool {
	if strings.ContainsAny(ep, " \t\r\n\\") {
		return true
	}
	lower := strings.ToLower(ep)
	if strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "https://") {
		return false
	}
	return !strings.HasPrefix(ep, "/") || strings.HasPrefix(ep, "//")
}

// normaliseEndpoint folds trailing slashes, fragment, query
// and repeated slashes: duplicate detection is a warning, so
// a simple fold is enough and deterministic. Wave12B:
// "/api/orders//", "/api//orders" and "/api/orders#x" all
// duplicated "/api/orders" undetected.
func normaliseEndpoint(ep string) string {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return ""
	}
	if i := strings.IndexAny(ep, "?#"); i >= 0 {
		ep = ep[:i]
	}
	ep = strings.ToLower(ep)
	scheme := ""
	if i := strings.Index(ep, "://"); i >= 0 {
		scheme, ep = ep[:i+3], ep[i+3:]
	}
	for strings.Contains(ep, "//") {
		ep = strings.ReplaceAll(ep, "//", "/")
	}
	ep = scheme + ep
	if trimmed := strings.TrimRight(ep, "/"); trimmed != "" {
		ep = trimmed
	}
	return ep
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// --- placeholder & secret scanning ---

var placeholderRe = regexp.MustCompile(
	`(?i)\b(todo|tbd|fixme|xxx|lorem\s+ipsum|placeholder|coming\s+soon|insert\s+here)\b` +
		// Wave12B: "[YOUR NAME]" and a lowercase template
		// variable "${client_name}" shipped clean; an
		// uppercase "${API_KEY}" is an env reference in a
		// fix recommendation and stays clean.
		`|\[(insert|todo|tbd|your|client|company|name|date)[^\]]*\]` +
		// Lane G 2026-12-23: "<client name>" / "<your
		// company>" angle placeholders shipped clean;
		// only "<insert" was covered. A bare "<id>" path
		// parameter stays clean (not in the word list).
		`|<(insert|your|client|company|name|date|todo|tbd)[^>]*>` +
		`|\{\{[^}]*\}\}|(?-i:\$\{[a-z][a-z0-9_]*\})`)

// Cheap necessary-condition prefilters (perf wave
// 2026-12-22): profiling Lint100FindingsClean showed ~90%
// of CPU in regexp backtracking, almost all of it proving
// clean fields contain no placeholder/secret. Each pattern
// below lists substrings every match must contain, so a
// field without any of them cannot match and the regex
// never runs. The regexes themselves are unchanged, so
// accepted/rejected text is identical. Case-insensitive
// patterns fold Unicode (e.g. a long-s in "pa\u017fsword"
// would match (?i)password), so their prefilter passes
// any non-ASCII text through to the regex untouched; the
// fold scan only ever vetoes pure-ASCII text, where ASCII
// folding is exactly what (?i) does to these needles.
func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// containsAnyFoldASCII reports whether s contains any
// needle under ASCII case folding. Needles are lowercase
// ASCII. Callers guarantee s is pure ASCII (see above).
func containsAnyFoldASCII(s string, needles []string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		for _, n := range needles {
			if n[0] != c || i+len(n) > len(s) {
				continue
			}
			match := true
			for j := 1; j < len(n); j++ {
				d := s[i+j]
				if d >= 'A' && d <= 'Z' {
					d += 'a' - 'A'
				}
				if d != n[j] {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

// isFormatChar reports whether r is an invisible format /
// bidi character. Wave12B 2026-12-22: a zero-width space
// inside "ghp_<ZWSP>..." or "pass<ZWSP>word=..." split
// every shape detector while rendering as the secret on
// the printed page.
func isFormatChar(r rune) bool {
	// Lane E 2026-12-23: variation selectors and tag
	// characters split a shape exactly like a ZWSP does.
	return r == 0x00ad || r == 0x034f || r == 0x061c ||
		r == 0x180e || (r >= 0x180b && r <= 0x180f) ||
		r == 0x17b4 || r == 0x17b5 ||
		(r >= 0x200b && r <= 0x200f) ||
		(r >= 0x202a && r <= 0x202e) ||
		r == 0x2060 || (r >= 0x2061 && r <= 0x2064) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0x115f || r == 0x1160 || r == 0x3164 ||
		(r >= 0xfe00 && r <= 0xfe0f) || r == 0xfeff ||
		r == 0xffa0 || r == 0xfffc ||
		(r >= 0xe0000 && r <= 0xe01ef)
}

// stripFormatChars removes invisible format characters.
// Detection-only: the original text is never rewritten.
func stripFormatChars(s string) string {
	if !hasNonASCII(s) {
		return s
	}
	found := false
	for _, r := range s {
		if isFormatChar(r) {
			found = true
			break
		}
	}
	if !found {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if !isFormatChar(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// decodeForScan undoes one layer of percent- and numeric-
// character-reference encoding for detection only:
// "ghp%5F..." and "password&#61;..." render as the secret
// in a URL/HTML report. Invalid sequences pass through
// verbatim; the decoded form is never emitted.
func decodeForScan(s string) string {
	if !strings.Contains(s, "%") && !strings.Contains(s, "&#") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			if v, ok := hexByte(s[i+1], s[i+2]); ok {
				b.WriteByte(v)
				i += 3
				continue
			}
		}
		if s[i] == '&' && i+2 < len(s) && s[i+1] == '#' {
			j := i + 2
			base := 10
			if j < len(s) && (s[j] == 'x' || s[j] == 'X') {
				base, j = 16, j+1
			}
			start, n := j, 0
			for j < len(s) && j-start < 7 {
				d := digitVal(s[j], base)
				if d < 0 {
					break
				}
				n, j = n*base+d, j+1
			}
			// Adversarial review: browsers also parse
			// "&#103hp_…" without the semicolon.
			if j > start && n > 0 && n <= 0x10ffff &&
				!(n >= 0xd800 && n <= 0xdfff) &&
				(j >= len(s) || s[j] == ';' ||
					(s[j] >= 'a' && s[j] <= 'z') ||
					(s[j] >= 'A' && s[j] <= 'Z')) {
				b.WriteRune(rune(n))
				i = j
				if i < len(s) && s[i] == ';' {
					i++
				}
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func hexByte(a, b byte) (byte, bool) {
	hi, lo := digitVal(a, 16), digitVal(b, 16)
	if hi < 0 || lo < 0 {
		return 0, false
	}
	return byte(hi<<4 | lo), true
}

func digitVal(c byte, base int) int {
	var v int
	switch {
	case c >= '0' && c <= '9':
		v = int(c - '0')
	case c >= 'a' && c <= 'f':
		v = int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		v = int(c-'A') + 10
	default:
		return -1
	}
	if v >= base {
		return -1
	}
	return v
}

// normalizeForScan is the detection view of a field:
// format characters stripped, one encoding layer undone,
// then format characters stripped again (an encoded ZWSP
// must not re-split the shape).
func normalizeForScan(s string) string {
	// Fast path: pure-ASCII text with no encoding markers
	// is already its own normalized view (every format
	// character is non-ASCII), so clean fields pay one
	// byte scan and no allocation.
	needsWork := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 || s[i] == '%' ||
			(s[i] == '&' && i+1 < len(s) && s[i+1] == '#') ||
			(s[i] == '&' && laneEHasEntitySemi(s, i)) ||
			(s[i] == '&' && i+1 < len(s) &&
				((s[i+1] >= 'a' && s[i+1] <= 'z') ||
					s[i+1] == '#')) ||
			(s[i] == '\\' && i+1 < len(s) &&
				(s[i+1] == 'u' || s[i+1] == 'U' ||
					s[i+1] == 'x' ||
					(s[i+1] >= '0' && s[i+1] <= '7'))) {
			needsWork = true
			break
		}
	}
	if !needsWork {
		// Lane J 2026-12-31: a leetspeak label is pure
		// ASCII, so it took this fast path past every
		// secret pattern ("passw0rd=…").
		if strings.ContainsAny(s, "0@$13457") {
			if folded := leetFoldTokens(s); folded != s {
				return folded
			}
		}
		return s
	}
	// Lane E 2026-12-23: fold fullwidth, undo escape and
	// named-entity spellings, and peel a second encoding
	// layer (%2567hp_... is %67hp_... is ghp_...), bounded
	// so nested encodings cannot loop the scan.
	out := s
	for layer := 0; layer < 6; layer++ {
		next := stripFormatChars(laneEDecodeEscapes(
			decodeForScan(stripFormatChars(
				advFoldLookalikes(laneEFoldFullwidth(out))))))
		if next == out {
			break
		}
		out = next
	}
	return out
}

// hasControlOrFormat reports whether text carries content
// that must not ship in a client report: invalid UTF-8,
// C0/C1/DEL control characters (terminal/log injection;
// tab and, in multi-line fields, newline/CRLF are ordinary
// text) and bidi override/isolate/mark characters. ZWJ/
// ZWNJ/ZWSP alone are not flagged: they are legitimate in
// emoji and several scripts, and normalizeForScan already
// stops them hiding a secret shape.
func hasControlOrFormat(text string, multiline bool) bool {
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			return true // invalid UTF-8
		}
		i += size
		switch {
		case r == '\t':
		case r == '\n' && multiline:
		case r == '\r' && multiline &&
			i < len(text) && text[i] == '\n':
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			return true
		case r == 0x061c || r == 0x200e || r == 0x200f ||
			(r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069):
			return true
		}
	}
	return false
}

var placeholderNeedles = []string{
	"todo", "tbd", "fixme", "xxx", "lorem",
	"placeholder", "coming", "insert",
}

// placeholderIn is placeholderRe.MatchString with the
// prefilter: every alternative needs one of the needles
// (folded), a '[', a '{{' or a '${'. The scan runs on the
// normalized view (wave12B) so an encoded or format-split
// placeholder cannot slip past.
func placeholderIn(text string) bool {
	text = normalizeForScan(text)
	if !hasNonASCII(text) && !strings.Contains(text, "[") &&
		!strings.Contains(text, "<") &&
		!strings.Contains(text, "{{") &&
		!strings.Contains(text, "${") &&
		!containsAnyFoldASCII(text, placeholderNeedles) {
		return false
	}
	return placeholderRe.MatchString(text)
}

// secretPatterns are shape detectors. Locations are reported
// redacted; matched values are never included in messages.
// A non-nil check vets each match's capture groups, for the
// two shapes a bare regex cannot separate from prose: bearer
// tokens ("Bearer authentication" is a sentence, not a leak)
// and credential assignments (password=[redacted] is the
// correct way to write one up). Review R6, 2026-12-22.
var secretPatterns = []struct {
	kind  string
	re    *regexp.Regexp
	check func(m []string) bool
	// needles are substrings every match must contain
	// (the prefilter above); fold matches them under
	// ASCII case folding for the (?i) patterns.
	needles []string
	fold    bool
}{
	// AKIA is a long-lived key, ASIA a temporary (STS) one;
	// both are 20 chars and equally secret.
	// The canonical AWS documentation example key ends
	// in EXAMPLE and is not a live credential.
	// Review 2026-12-26: a raw canary marker is the
	// proof value itself; it shipped clean because no
	// shape named it. Separator disguises fold in
	// normalizeForScan only for format/fullwidth, so
	// dot/space spellings are in the pattern.
	{"canary_marker", regexp.MustCompile(`(?i)\bb0la[-.\s]canary[-.\s][0-9a-f]{32}\b`), nil,
		[]string{"b0la"}, true},
	{"aws_access_key_id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		func(m []string) bool {
			return !strings.HasSuffix(m[0], "EXAMPLE")
		}, []string{"AKIA", "ASIA"}, false},
	// Wave3A 2026-12-22: ghp_ is only the personal-access
	// prefix; OAuth/user/server/refresh tokens (gho_/ghu_/
	// ghs_/ghr_) shipped unscanned.
	{"github_token", regexp.MustCompile(`\bgh[opusr]_[A-Za-z0-9]{20,}\b`), nil,
		[]string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}, false},
	{"github_token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`), nil, []string{"github_pat_"}, false},
	{"gitlab_token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`), nil, []string{"glpat-"}, false},
	{"npm_token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{20,}\b`),
		advProviderBodyLike("npm_"), []string{"npm_"}, false},
	{"google_api_key", regexp.MustCompile(`\bAIza[A-Za-z0-9_-]{30,}\b`), nil, []string{"AIza"}, false},
	// Stripe secret/restricted keys; pk_ publishable keys
	// are public by design and stay clean.
	{"stripe_secret_key", regexp.MustCompile(`\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b`), nil,
		[]string{"k_live_", "k_test_"}, false},
	// Webhook URLs are bearer credentials in URL form.
	{"slack_webhook", regexp.MustCompile(`(?i)hooks\.slack\.com/services/[A-Za-z0-9/]{20,}`), nil,
		[]string{"hooks.slack.com"}, true},
	{"discord_webhook", regexp.MustCompile(`(?i)(?:discord|discordapp)\.com/api/webhooks/[0-9]{10,}/[A-Za-z0-9_-]{20,}`), nil,
		[]string{"api/webhooks/"}, true},
	// sk- style API secret keys (OpenAI sk-/sk-proj-,
	// Anthropic sk-ant- and kin): the hyphenated body is
	// long and token-charset, so ordinary words stay clean.
	{"sk_secret_key", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
		advSKLike, []string{"sk-"}, false},
	// Wave12B 2026-12-22: Slack app-level tokens (xapp-),
	// SendGrid keys and Twilio API-key SIDs shipped clean.
	{"slack_token", regexp.MustCompile(`\b(?:xox[baprs]|xapp)-[A-Za-z0-9-]{10,}\b`), nil,
		[]string{"xox", "xapp-"}, false},
	{"sendgrid_key", regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`), nil,
		[]string{"SG."}, false},
	{"twilio_api_key", regexp.MustCompile(`\bSK[0-9a-f]{32}\b`), nil, []string{"SK"}, false},
	// JWT: three base64url segments, the header segment
	// starting eyJ (base64 for {" ). Segment floors keep
	// version strings and dotted names out.
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), nil, []string{"eyJ"}, false},
	// Wave12B: the quoted and colon forms ("Bearer \"...\"",
	// "Bearer: ...") shipped clean; the same prose vetting
	// keeps "Bearer: authentication" clean.
	{"bearer_token", regexp.MustCompile(`(?i)\bbearer\s*[:=]?\s*["']?([A-Za-z0-9._~+/=-]{8,})`),
		func(m []string) bool { return bearerTokenLike(m[1]) },
		[]string{"bearer"}, true},
	// Credential assignments: password=, api_key= and kin,
	// including prefixed keys (db_password=) and the quoted
	// JSON form ("password": "..."). Capture groups are
	// separator, opening quote and value for the prose/
	// redaction vetting in credentialAssignmentLike.
	{"credential_assignment", regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_-])[A-Za-z0-9_-]*` +
			// Wave12B: refresh/id tokens, private/access/
			// signing/encryption keys, api/app secrets and
			// a bare "secret=" shipped clean. Longer forms
			// precede bare "secret" so secret_key= still
			// matches whole.
			`(?:pass[-_ ]?word|pass[-_ ]?phrase|passwd|api[_-]?key|secret[_-]?access[_-]?key|secret[_-]?key|` +
			`access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|` +
			`private[_-]?key|access[_-]?key|signing[_-]?key|encryption[_-]?key|` +
			// 2026-12-29c: code/phrase/exponent/cookie labels.
			`reset[_-]?code|two[_-]?factor[_-]?code|security[_-]?code|` +
			`recovery[_-]?codes?|backup[_-]?codes?|confirmation[_-]?code|` +
			`verification[_-]?code|otp[_-]?code|mnemonic(?:[_-]?phrase)?|` +
			`seed[_-]?phrase|private[_-]?exponent|pin[_-]?code|` +
			`set[_]?cookie|passcode|` +
			// 2026-12-29d: next code/key label family.
			`access[_-]?code|activation[_-]?code|unlock[_-]?code|` +
			`invite[_-]?code|pairing[_-]?code|totp[_-]?code|` +
			`authenticator[_-]?code|derived[_-]?key|root[_-]?key|` +
			`backup[_-]?key|vault[_-]?key|` +
			`client[_-]?secret|api[_-]?secret|app[_-]?secret|secret)` +
			`["']?\s*([:=])\s*(["']?)([^\s"',;\]}]{4,})`),
		credentialAssignmentLike,
		// Exact keyword forms: password/passwd as-is,
		// api[_-]?key and access/auth[_-]?token spelled
		// out, and "secret" covers secret[_-]?key,
		// secret[_-]?access[_-]?key and client[_-]?secret.
		// Bare "api"/"auth" needles would fire on every
		// /api/ endpoint and "Authorization" mention.
		[]string{"password", "pass-word", "pass word", "pass_word",
			"passphrase", "pass-phrase", "pass phrase", "pass_phrase", "passwd", "apikey", "api_key", "api-key",
			"secret", "accesstoken", "access_token", "access-token",
			"authtoken", "auth_token", "auth-token",
			"refreshtoken", "refresh_token", "refresh-token",
			"idtoken", "id_token", "id-token",
			"privatekey", "private_key", "private-key",
			"accesskey", "access_key", "access-key",
			"signingkey", "signing_key", "signing-key",
			"encryptionkey", "encryption_key", "encryption-key",
			"resetcode", "reset_code", "reset-code", "twofactorcode",
			"two_factor_code", "two-factor-code", "securitycode",
			"security_code", "security-code", "recoverycode",
			"recovery_code", "recovery-code", "backupcode",
			"backup_code", "backup-code", "confirmationcode",
			"confirmation_code", "confirmation-code",
			"verificationcode", "verification_code",
			"verification-code", "otpcode", "otp_code", "otp-code",
			"mnemonic", "seedphrase", "seed_phrase", "seed-phrase",
			"privateexponent", "private_exponent",
			"private-exponent", "pincode", "pin_code", "pin-code",
			"setcookie", "set_cookie", "passcode",
			"accesscode", "access_code", "access-code",
			"activationcode", "activation_code", "activation-code",
			"unlockcode", "unlock_code", "unlock-code",
			"invitecode", "invite_code", "invite-code",
			"pairingcode", "pairing_code", "pairing-code",
			"totpcode", "totp_code", "totp-code",
			"authenticatorcode", "authenticator_code",
			"authenticator-code", "derivedkey", "derived_key",
			"derived-key", "rootkey", "root_key", "root-key",
			"backupkey", "backup_key", "backup-key",
			"vaultkey", "vault_key", "vault-key"}, true},
	{"private_key", regexp.MustCompile(`-----` + `BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----`), nil, []string{"PRIVATE KEY"}, false},
	// Wave3A 2026-12-22: credential-bearing forms a shape
	// list missed — basic-auth URLs (an endpoint field
	// with userinfo shipped clean), Basic/Cookie headers,
	// and bare query credentials (?token=, ?session=).
	// Each is vetted so the redacted/prose form passes.
	{"basic_auth_url", regexp.MustCompile(`(?i)\bhttps?://([^\s/@:]+):([^\s/@]+)@([^\s/@:]+)?`),
		basicAuthURLLike, []string{"://"}, true},
	{"authorization_basic", regexp.MustCompile(`(?i)\bauthorization\s*:\s*basic\s+([A-Za-z0-9+/=]{8,})`),
		func(m []string) bool { return bearerTokenLike(m[1]) },
		[]string{"basic"}, true},
	{"cookie_header", regexp.MustCompile(`(?i)\b(?:set-)?cookie\s*:\s*([A-Za-z0-9_-]+)=([^\s;]{8,})`),
		func(m []string) bool { return advCookieLike(m[1], m[2]) },
		[]string{"cookie"}, true},
	{"query_credential", regexp.MustCompile(`(?i)[?&](?:token|session|sessionid|session_id|jwt)=([^\s&#]{4,})`),
		func(m []string) bool { return queryCredentialLike(m[1]) },
		[]string{"token=", "session=", "sessionid=", "session_id=", "jwt="}, true},
	// Wave12B: the same pairs outside a ?query shipped
	// clean — a fragment "#token=", "?secret="/" ?auth=",
	// a path parameter ";jsessionid=" and a bare captured
	// "session=..." cookie pair. The query vetting keeps
	// state words ("session=active", "auth=basic",
	// "token=expired") clean.
	{"credential_pair", regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_-])(?:token|session|sessionid|session_id|jsessionid|sid|auth|jwt)=([^\s;,&#"']{4,})`),
		func(m []string) bool { return queryCredentialLike(m[1]) },
		[]string{"token=", "session=", "sessionid=", "session_id=",
			"jsessionid=", "sid=", "auth=", "jwt="}, true},
}

// secretKindsIn returns the kind of every pattern with at
// least one accepted match in text, in pattern order. The
// vetted patterns search incrementally and stop at the first
// accepted match, so a long field full of rejected prose
// matches is never materialised as a match list.
func secretKindsIn(text string) []string {
	return secretKindsInDepth(text, 0)
}

func secretKindsInDepth(text string, depth int) []string {
	// Wave12B: detect on the normalized view so format-
	// split or percent/entity-encoded shapes still match.
	text = normalizeForScan(text)
	var kinds []string
	nonASCII := hasNonASCII(text)
	for _, p := range secretPatterns {
		if p.fold {
			if !nonASCII && !containsAnyFoldASCII(text, p.needles) {
				continue
			}
		} else {
			found := false
			for _, n := range p.needles {
				if strings.Contains(text, n) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if p.check == nil {
			if p.re.MatchString(text) {
				kinds = append(kinds, p.kind)
			}
			continue
		}
		for rest := text; rest != ""; {
			loc := p.re.FindStringSubmatchIndex(rest)
			if loc == nil {
				break
			}
			m := make([]string, len(loc)/2)
			for i := range m {
				if loc[2*i] >= 0 {
					m[i] = rest[loc[2*i]:loc[2*i+1]]
				}
			}
			if p.check(m) {
				kinds = append(kinds, p.kind)
				break
			}
			_, size := utf8.DecodeRuneInString(rest[loc[0]:])
			rest = rest[loc[0]+size:]
		}
	}
	// Adversarial review: a whole secret wrapped in
	// base64/hex/base32 decodes to the secret for any
	// consumer; rescan the decoded form (bounded depth
	// so nested wrappers terminate).
	if depth < 2 {
		// Quoted-printable is an extra view, not folded
		// into normalizeForScan: folding "=2a" would eat
		// the separator in "password=2a…".
		if qp := advQPDecode(text); qp != text {
			kinds = append(kinds,
				secretKindsInDepth(qp, depth+1)...)
		}
		kinds = append(kinds, advEncodedKinds(text,
			func(decoded string) []string {
				return secretKindsInDepth(decoded, depth+1)
			})...)
	}
	// Dedupe preserving pattern order: overlapping
	// detectors (plain + encoded, generic + https
	// userinfo) must not double-report one leak.
	seen := map[string]bool{}
	out := kinds[:0]
	for _, k := range kinds {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// reportableFindingID is the form of a finding id issues may
// carry: the id itself, unless it is secret- or placeholder-
// shaped, in which case republishing it in FindingID or a
// scan location would ship the very string the gate exists
// to stop (review R6). The scan of the id field still errors.
// Wave3A 2026-12-22: control/ESC/bidi characters, location-
// breaking brackets and oversized ids are log/terminal
// injection in the same republication slots, so they are
// redacted too; ordinary ids (F-001) pass verbatim.
func reportableFindingID(id string) string {
	if id == "" {
		return ""
	}
	if len(id) > 128 || !utf8.ValidString(id) ||
		strings.ContainsAny(id, "[]") {
		return "[redacted]"
	}
	for _, r := range id {
		// Wave12B: C1 controls (0x9b is CSI) and invisible
		// format characters are the same injection/spoofing
		// in an id, which has no legitimate use for either.
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) ||
			isFormatChar(r) {
			return "[redacted]"
		}
	}
	if placeholderIn(id) || len(secretKindsIn(id)) > 0 {
		return "[redacted]"
	}
	return id
}

// bearerTokenLike separates a pasted bearer token from prose
// after the word "bearer": "Bearer authentication" and
// "bearer credentials" are sentences (review R6 false
// positives), a real token is long and token-charset. A
// candidate counts when it is at least 12 chars and carries
// a digit or a strong token symbol (. _ ~ + / = — a hyphen
// alone is just a hyphenated word), or is a long mixed-case
// or very long letter string. Trailing sentence punctuation
// is not part of the token.
func bearerTokenLike(tok string) bool {
	tok = strings.TrimRight(tok, ".,;:)")
	if len(tok) < 12 {
		return false
	}
	var digit, symbol, upper, lower bool
	for _, r := range tok {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case strings.ContainsRune("._~+/=", r):
			symbol = true
		}
	}
	return digit || symbol || (upper && lower && len(tok) >= 20) || len(tok) >= 28
}

// credentialAssignmentLike vets a password=/api_key= style
// match. Redacted, placeholder, example and environment-
// reference values are how a report should write these up,
// so they pass; an unquoted all-letter value after a colon
// is prose ("password: authentication is required"), while
// the equals and quoted forms are literal assignments and
// count. The accepted cost: an unquoted all-letter password
// after a colon ("password: hunter") is not flagged.
func credentialAssignmentLike(m []string) bool {
	sep, quote := m[1], m[2]
	value := strings.TrimRight(m[3], ".)]}>")
	if len(value) < 4 {
		return false
	}
	if advSafeEnum(value) {
		return false
	}
	lower := strings.ToLower(value)
	// Environment/template references and bracketed
	// redactions name a secret, they do not carry one.
	if strings.HasPrefix(lower, "$") || strings.HasPrefix(lower, "{{") ||
		strings.HasPrefix(lower, "<") || strings.HasPrefix(lower, "[") {
		return false
	}
	for _, safe := range []string{
		"redacted", "changeme", "change-me", "example", "sample",
		"dummy", "placeholder", "your-", "your_", "insert", "todo",
		"xxx", "***", "none", "null", "undefined", "required",
		"optional", "missing", "empty", "unset", "not-set",
		"not_set", "n/a", "true", "false",
	} {
		if lower == safe || strings.HasPrefix(lower, safe+"-") ||
			strings.HasPrefix(lower, safe+"_") {
			return false
		}
	}
	if sep == ":" && quote == "" {
		// Hyphenated prose ("password: reset-required",
		// "api_key: X-Api-Key") names a state/header.
		if advHyphenProse(value) {
			return false
		}
		for _, r := range value {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
				return true // digit/symbol: not a prose word
			}
		}
		return false
	}
	return true
}

// safeCredentialValue reports whether a captured credential
// value is a redaction/placeholder/example form — how a
// report should write these up — rather than a live value.
func safeCredentialValue(value string) bool {
	if advSafeEnum(value) {
		return true
	}
	value = strings.TrimRight(value, ".,)]}>\"'")
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "$") || strings.HasPrefix(lower, "{{") ||
		strings.HasPrefix(lower, "<") || strings.HasPrefix(lower, "[") {
		return true
	}
	for _, safe := range []string{
		"redacted", "changeme", "change-me", "example", "sample",
		"dummy", "placeholder", "your-", "your_", "insert", "todo",
		"xxx", "***", "none", "null", "undefined", "required",
		"optional", "missing", "empty", "unset", "not-set",
		"not_set", "n/a", "true", "false", "password", "passwd",
		"pass", "user", "username", "expired", "invalid",
	} {
		if lower == safe || strings.HasPrefix(lower, safe+"-") ||
			strings.HasPrefix(lower, safe+"_") {
			return true
		}
	}
	return false
}

// basicAuthURLLike vets https://user:pass@host: the
// documented-example form (user:password@) passes, a real
// password in userinfo is a shipped credential.
func basicAuthURLLike(m []string) bool {
	host := ""
	if len(m) > 3 {
		host = m[3]
	}
	return advUserinfoLike(m[1], m[2], host)
}

// queryCredentialLike vets ?token=/?session= values: a
// redaction or a plain lowercase state word ("token=
// expired") is prose; a digit/symbol/mixed-case value is
// a live credential in a URL that will be logged.
func queryCredentialLike(value string) bool {
	value = strings.TrimRight(value, ".,)]}>\"'")
	if len(value) < 4 || safeCredentialValue(value) ||
		advHyphenProse(value) {
		return false
	}
	var digit, symbol, upper, lower bool
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		default:
			symbol = true
		}
	}
	return digit || symbol || (upper && lower && len(value) >= 12)
}

func scanText(add addFunc, findingID, field, text string) {
	if text == "" {
		return
	}
	loc := field
	if findingID != "" {
		loc = "findings[" + findingID + "]." + field
	}
	// Wave12B: control/bidi/invalid-UTF-8 content is
	// terminal/log injection in a shipped report and
	// errored nowhere before. Multi-line fields may carry
	// newlines; single-line fields may not.
	multiline := field == "body" || field == "executive_summary" ||
		field == "description" || field == "fix_recommendation" ||
		field == "analyst_downgrade_note"
	if hasControlOrFormat(text, multiline) {
		add(SeverityError, CodeControlCharacters, findingID,
			"control or format characters at %s [redacted]", loc)
	}
	if placeholderIn(text) {
		// Never echo the match (review 2026-12-22): the
		// bracket/template alternatives match whole spans
		// like "[insert <token>]" or "{{ <token> }}", so
		// naming the match republishes whatever secret was
		// pasted inside the placeholder. Location only,
		// same discipline as secret-shaped matches.
		add(SeverityError, CodePlaceholderText, findingID,
			"placeholder text at %s [redacted]", loc)
	}
	for _, kind := range secretKindsIn(text) {
		add(SeverityError, CodeSecretShaped, findingID,
			"secret-shaped string (%s) at %s [redacted]", kind, loc)
	}
}
