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
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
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
	CodeMissingTitle          = "missing_title"
	CodeEmptyReportClaims     = "empty_report_claims_findings"
	CodeNoFindings            = "no_findings"
	CodeCountsMismatch        = "counts_mismatch"
	CodeDuplicateFindingID    = "duplicate_finding_id"
	CodeDuplicateEndpoint     = "duplicate_endpoint_class"
	CodeMissingFindingID      = "missing_finding_id"
	CodeMissingEndpoint       = "missing_endpoint"
	CodeMissingIdentities     = "missing_identities"
	CodeSameIdentity          = "owner_equals_attacker"
	CodeMissingCanaryProof    = "missing_canary_proof"
	CodeMissingSecondRun      = "missing_second_clean_run"
	CodeMissingUnauthControl  = "missing_unauthenticated_control"
	CodeMissingEvidenceRefs   = "missing_evidence_refs"
	CodeMissingFix            = "missing_fix_recommendation"
	CodeWeakFix               = "weak_fix_recommendation"
	CodeSharedByDesign        = "shared_by_design_confirmed"
	CodeSeverityInconsistent  = "severity_inconsistent"
	CodeUnknownSeverity       = "unknown_severity"
	CodeUnknownVerdict        = "unknown_verdict"
	CodeMissingTaxonomyFamily = "missing_taxonomy_family"
	CodePlaceholderText       = "placeholder_text"
	CodeSecretShaped          = "secret_shaped_string"
	CodeBlankEvidenceRef      = "blank_evidence_ref"
	CodeMalformedEndpoint     = "malformed_endpoint"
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
// Warnings do not block.
func (r Result) Pass() bool { return r.Summary.Errors == 0 }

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

	if strings.TrimSpace(doc.Title) == "" {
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
	for _, sev := range sortedKeys(doc.Summary.BySeverity) {
		want := doc.Summary.BySeverity[sev]
		canon, ok := canonicalSeverity(sev)
		if !ok {
			add(SeverityError, CodeCountsMismatch, "",
				"summary counts an unknown severity [value redacted]")
			continue
		}
		if want != bySeverity[canon] {
			add(SeverityError, CodeCountsMismatch, "",
				"summary claims %d %s finding(s) but %d are listed",
				want, canon, bySeverity[canon])
		}
	}
	// A severity present in findings but absent from a
	// non-empty claimed breakdown is also a mismatch.
	if len(doc.Summary.BySeverity) > 0 {
		claimedSev := map[string]bool{}
		for sev := range doc.Summary.BySeverity {
			if canon, ok := canonicalSeverity(sev); ok {
				claimedSev[canon] = true
			}
		}
		for _, sev := range sortedKeys(bySeverity) {
			if !claimedSev[sev] {
				add(SeverityError, CodeCountsMismatch, "",
					"summary severity breakdown omits %d listed %s finding(s)",
					bySeverity[sev], sev)
			}
		}
	}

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
		if id != "" {
			seenID[id]++
			if seenID[id] == 2 {
				add(SeverityError, CodeDuplicateFindingID, displayID,
					"finding id %q is used more than once", displayID)
			}
		}
		ep := normaliseEndpoint(f.Endpoint)
		if ep != "" {
			key := ep + "\x00" + strings.ToLower(strings.TrimSpace(f.Class))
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

	if strings.TrimSpace(f.ID) == "" {
		add(SeverityError, CodeMissingFindingID, "", "finding has no id")
	}
	if !knownVerdicts[verdict] {
		add(SeverityError, CodeUnknownVerdict, id,
			"verdict is not a recognised verdict [value redacted]")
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

	if strings.TrimSpace(f.Endpoint) == "" {
		sevFor := SeverityWarning
		if isConfirmed {
			sevFor = SeverityError
		}
		add(sevFor, CodeMissingEndpoint, id, "endpoint is empty")
	} else if ep := strings.TrimSpace(f.Endpoint); !strings.HasPrefix(ep, "/") &&
		!strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
		add(SeverityWarning, CodeMalformedEndpoint, id,
			"endpoint is neither a path nor an http(s) URL [value redacted]")
	}

	owner := strings.TrimSpace(f.OwnerIdentity)
	attacker := strings.TrimSpace(f.AttackerIdentity)
	if isConfirmed {
		if owner == "" || attacker == "" {
			add(SeverityError, CodeMissingIdentities, id,
				"CONFIRMED finding must name owner and attacker identities")
		} else if strings.EqualFold(owner, attacker) {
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
		if strings.TrimSpace(f.FixRecommendation) == "" {
			add(SeverityError, CodeMissingFix, id,
				"CONFIRMED finding has no fix recommendation")
		} else if len(strings.TrimSpace(f.FixRecommendation)) < 20 {
			add(SeverityWarning, CodeWeakFix, id,
				"fix recommendation is too short to be actionable")
		}
		if f.SharedByDesign && strings.TrimSpace(f.AnalystDowngradeNote) == "" {
			add(SeverityError, CodeSharedByDesign, id,
				"shared-by-design resource is CONFIRMED without an analyst downgrade note")
		}
		if strings.TrimSpace(f.TaxonomyFamily) == "" {
			add(SeverityWarning, CodeMissingTaxonomyFamily, id,
				"CONFIRMED finding has no taxonomy family")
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
	}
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

// actionOf derives read/write/delete/function from Action,
// falling back to the class label.
func actionOf(f Finding) string {
	a := strings.ToLower(strings.TrimSpace(f.Action))
	switch {
	case strings.Contains(a, "delete") || strings.Contains(a, "destroy"):
		return "delete"
	case strings.Contains(a, "write") || strings.Contains(a, "update") ||
		strings.Contains(a, "create") || strings.Contains(a, "modify"):
		return "write"
	case strings.Contains(a, "function") || strings.Contains(a, "admin"):
		return "function"
	case strings.Contains(a, "read") || strings.Contains(a, "view"):
		return "read"
	}
	c := strings.ToLower(strings.TrimSpace(f.Class))
	switch {
	case strings.Contains(c, "delete"):
		return "delete"
	case strings.Contains(c, "write") || strings.Contains(c, "state_transition"):
		return "write"
	case strings.Contains(c, "function"):
		return "function"
	case strings.Contains(c, "read") || strings.Contains(c, "cache_leak"):
		return "read"
	default:
		return "other"
	}
}

func hasUsableRef(refs []string) bool {
	for _, r := range refs {
		if strings.TrimSpace(r) != "" {
			return true
		}
	}
	return false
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
			sum += v
		}
	}
	if sum > n {
		n = sum
	}
	return n
}

// normaliseEndpoint folds trailing slash and case in the
// scheme/host part only loosely: duplicate detection is a
// warning, so a simple fold is enough and deterministic.
func normaliseEndpoint(ep string) string {
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return ""
	}
	if i := strings.Index(ep, "?"); i >= 0 {
		ep = ep[:i]
	}
	ep = strings.TrimSuffix(ep, "/")
	return strings.ToLower(ep)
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
		`|\[(insert|todo|tbd)[^\]]*\]|<insert[^>]*>|\{\{[^}]*\}\}`)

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

var placeholderNeedles = []string{
	"todo", "tbd", "fixme", "xxx", "lorem",
	"placeholder", "coming", "insert",
}

// placeholderIn is placeholderRe.MatchString with the
// prefilter: every alternative needs one of the needles
// (folded), a '[', or a '{{'.
func placeholderIn(text string) bool {
	if !hasNonASCII(text) && !strings.Contains(text, "[") &&
		!strings.Contains(text, "{{") &&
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
	{"aws_access_key_id", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), nil, []string{"AKIA", "ASIA"}, false},
	{"github_token", regexp.MustCompile(`\bghp_[A-Za-z0-9]{20,}\b`), nil, []string{"ghp_"}, false},
	{"github_token", regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`), nil, []string{"github_pat_"}, false},
	// sk- style API secret keys (OpenAI sk-/sk-proj-,
	// Anthropic sk-ant- and kin): the hyphenated body is
	// long and token-charset, so ordinary words stay clean.
	{"sk_secret_key", regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`), nil, []string{"sk-"}, false},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`), nil, []string{"xox"}, false},
	// JWT: three base64url segments, the header segment
	// starting eyJ (base64 for {" ). Segment floors keep
	// version strings and dotted names out.
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), nil, []string{"eyJ"}, false},
	{"bearer_token", regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})`),
		func(m []string) bool { return bearerTokenLike(m[1]) },
		[]string{"bearer"}, true},
	// Credential assignments: password=, api_key= and kin,
	// including prefixed keys (db_password=) and the quoted
	// JSON form ("password": "..."). Capture groups are
	// separator, opening quote and value for the prose/
	// redaction vetting in credentialAssignmentLike.
	{"credential_assignment", regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9_-])[A-Za-z0-9_-]*` +
			`(?:password|passwd|api[_-]?key|secret[_-]?access[_-]?key|secret[_-]?key|` +
			`access[_-]?token|auth[_-]?token|client[_-]?secret)` +
			`["']?\s*([:=])\s*(["']?)([^\s"',;\]}]{4,})`),
		credentialAssignmentLike,
		// Exact keyword forms: password/passwd as-is,
		// api[_-]?key and access/auth[_-]?token spelled
		// out, and "secret" covers secret[_-]?key,
		// secret[_-]?access[_-]?key and client[_-]?secret.
		// Bare "api"/"auth" needles would fire on every
		// /api/ endpoint and "Authorization" mention.
		[]string{"password", "passwd", "apikey", "api_key", "api-key",
			"secret", "accesstoken", "access_token", "access-token",
			"authtoken", "auth_token", "auth-token"}, true},
	{"private_key", regexp.MustCompile(`-----` + `BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`), nil, []string{"PRIVATE KEY"}, false},
}

// secretKindsIn returns the kind of every pattern with at
// least one accepted match in text, in pattern order. The
// vetted patterns search incrementally and stop at the first
// accepted match, so a long field full of rejected prose
// matches is never materialised as a match list.
func secretKindsIn(text string) []string {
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
	return kinds
}

// reportableFindingID is the form of a finding id issues may
// carry: the id itself, unless it is secret- or placeholder-
// shaped, in which case republishing it in FindingID or a
// scan location would ship the very string the gate exists
// to stop (review R6). The scan of the id field still errors.
func reportableFindingID(id string) string {
	if id == "" {
		return ""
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
		for _, r := range value {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
				return true // digit/symbol: not a prose word
			}
		}
		return false
	}
	return true
}

func scanText(add addFunc, findingID, field, text string) {
	if text == "" {
		return
	}
	loc := field
	if findingID != "" {
		loc = "findings[" + findingID + "]." + field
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
