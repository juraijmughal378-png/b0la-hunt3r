package reportlint

// SARIF 2.1.0 / JSON export of lint issues (2026-12-22), so a
// report-quality gate can run in CI and surface in code
// scanning next to the analysis results internal/sarif
// already emits. The log reuses internal/sarif's types.
//
// Mapping, kept literal and deterministic:
//
//   - rule id = the issue code, verbatim (e.g.
//     "missing_taxonomy_family"), one declared rule per
//     distinct code, sorted by code;
//   - level = "error" for SeverityError, "warning" for
//     SeverityWarning (and for any unrecognised severity:
//     an unknown severity must not silently become a pass);
//   - location = the finding id (artifact URI and logical
//     location name); document-level issues locate at
//     "report";
//   - message = the issue message.
//
// Pure and offline: no network, no clock, the input is never
// mutated, and the same issues in any order render the same
// bytes (results are sorted errors-first, then code, finding
// id and message, matching Lint's own order).
//
// Redaction: Lint already reports secret/placeholder matches
// by redacted location only, but Issue is a plain struct a
// caller can hand-build, so the export re-checks every field
// it emits with the same detectors before it ships: a secret-
// or placeholder-shaped finding id or message is redacted, a
// code outside [a-z0-9_.-] is folded, and a secret-shaped
// code is replaced. That pre-scrub is also why MarshalSARIFJSON
// encodes the log through a defined alias type instead of
// sarif.Log.Marshal: that normaliser canonicalises rule ids
// to upper case, which would break the rule-id = issue-code
// contract above. Nothing reaches the alias encoder that has
// not passed the checks in this file.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sarif"
)

// sarifDocumentLocation is where document-level issues (no
// finding id) are located.
const sarifDocumentLocation = "report"

// SARIFLog converts the lint result to a SARIF 2.1.0 log.
func (r Result) SARIFLog() *sarif.Log {
	return IssuesToSARIF(r.Issues)
}

// MarshalSARIFJSON renders the lint result as indented
// SARIF 2.1.0 JSON. An empty result renders "results": [],
// never null.
func (r Result) MarshalSARIFJSON() ([]byte, error) {
	return MarshalIssuesSARIFJSON(r.Issues)
}

// MarshalIssuesSARIFJSON renders issues as indented SARIF
// 2.1.0 JSON; see IssuesToSARIF for the mapping.
func MarshalIssuesSARIFJSON(issues []Issue) ([]byte, error) {
	// Defined alias: same struct tags, none of sarif.Log's
	// methods, so rule ids stay exactly the issue codes.
	// IssuesToSARIF has already scrubbed every emitted field.
	type logAlias sarif.Log
	return json.MarshalIndent((*logAlias)(IssuesToSARIF(issues)), "", "  ")
}

// IssuesToSARIF converts lint issues to a SARIF 2.1.0 log:
// rule ids are the issue codes, levels are error/warning and
// locations carry the finding id (or "report" for
// document-level issues). The input slice is not mutated.
func IssuesToSARIF(issues []Issue) *sarif.Log {
	sorted := make([]Issue, len(issues))
	copy(sorted, issues)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if ea, eb := a.Severity == SeverityError, b.Severity == SeverityError; ea != eb {
			return ea
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		if a.FindingID != b.FindingID {
			return a.FindingID < b.FindingID
		}
		return a.Message < b.Message
	})

	results := []sarif.Result{}
	ruleLevel := map[string]string{}
	for _, issue := range sorted {
		code := sarifRuleID(issue.Code)
		level := sarifLevel(issue.Severity)
		if ruleLevel[code] != "error" {
			ruleLevel[code] = level
		}
		findingID := sarifFindingID(reportableFindingID(strings.TrimSpace(issue.FindingID)))
		location := findingID
		if location == "" {
			location = sarifDocumentLocation
		}
		message := sarifMessage(issue.Message, code)
		sum := sha256.Sum256([]byte(strings.Join(
			[]string{code, level, location, message}, "\x00")))
		results = append(results, sarif.Result{
			RuleID:  code,
			Level:   level,
			Message: sarif.Text{Text: message},
			Locations: []sarif.Location{{
				PhysicalLocation: sarif.PhysicalLocation{
					ArtifactLocation: sarif.ArtifactLocation{URI: location}},
				LogicalLocations: []sarif.LogicalLocation{{
					Name: location, Kind: "finding"}},
			}},
			Fingerprints: map[string]string{
				"b0la/reportlint/v1": hex.EncodeToString(sum[:]),
			},
			Properties: map[string]any{
				"code":      code,
				"findingId": findingID,
				"severity":  level,
			},
		})
	}

	codes := make([]string, 0, len(ruleLevel))
	for code := range ruleLevel {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	rules := []sarif.Rule{}
	for _, code := range codes {
		rules = append(rules, sarif.Rule{
			ID:   code,
			Name: code,
			ShortDescription: sarif.Text{
				Text: "Report lint issue: " + code + "."},
			FullDescription: sarif.Text{
				Text: "The client-report quality gate (internal/reportlint) raised " +
					code + ". Errors block delivery; warnings should be reviewed."},
			DefaultConfiguration: sarif.Configuration{Level: ruleLevel[code]},
		})
	}

	return &sarif.Log{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarif.Run{{
			Tool: sarif.Tool{Driver: sarif.Driver{
				Name:           "B0LA-HUNT3R",
				Version:        sarif.ToolVersion,
				InformationURI: "https://github.com/juraijmughal378-png/b0la-hunt3r",
				Rules:          rules,
				FullDescription: sarif.Text{
					Text: "The verification-first BOLA / access-control testing agent. " +
						"This run is the client-report quality gate (reportlint)."},
			}},
			Results: results,
		}},
	}
}

// sarifLevel maps a lint severity to a SARIF level. Only
// SeverityError is "error"; everything else, recognised or
// not, is "warning".
func sarifLevel(sev IssueSeverity) string {
	if sev == SeverityError {
		return "error"
	}
	return "warning"
}

// sarifRuleID renders an issue code as a rule id: verbatim
// for every real code (all are [a-z0-9_]), folded to that
// charset for hand-built input, and replaced outright when
// secret- or placeholder-shaped.
func sarifRuleID(code string) string {
	code = strings.TrimSpace(code)
	if code == "" {
		return "unknown_issue"
	}
	if placeholderIn(code) || len(secretKindsIn(code)) > 0 {
		return "redacted_issue"
	}
	var b strings.Builder
	for _, r := range strings.ToLower(code) {
		if ('a' <= r && r <= 'z') || ('0' <= r && r <= '9') ||
			r == '_' || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 128 {
			break
		}
	}
	out := strings.Trim(b.String(), "_.-")
	if out == "" {
		return "unknown_issue"
	}
	return out
}

// sarifMessage renders an issue message: verbatim unless
// empty (the code stands in), secret-shaped, or carrying a
// bracket/template placeholder span (redacted whole — such
// a span can contain a pasted secret, the same discipline
// scanText applies; the bare word "placeholder" in Lint's
// own placeholder_text message is not a span and survives).
// Bounded so a hand-built message cannot bloat the log.
func sarifMessage(message, code string) string {
	message = strings.TrimSpace(message)
	if message == "" {
		return code
	}
	lower := strings.ToLower(message)
	if len(secretKindsIn(message)) > 0 ||
		strings.Contains(lower, "[insert") ||
		strings.Contains(lower, "[todo") ||
		strings.Contains(lower, "[tbd") ||
		strings.Contains(lower, "<insert") ||
		strings.Contains(message, "{{") {
		return "[redacted]"
	}
	if utf8.RuneCountInString(message) > 4096 {
		message = string([]rune(message)[:4096]) + "…"
	}
	return message
}

// sarifFindingID renders a finding id for SARIF locations
// and properties (review3 2026-12-22). The id becomes an
// artifact URI, so it must never be a path: an id like
// "../../etc/passwd", an absolute path or a URL would
// point code-scanning consumers outside the report, and
// control/bidi characters or a multi-megabyte id would
// ride into every result. Slug-shaped ids (the normal
// F-001 form) pass verbatim; anything else is replaced by
// a deterministic hash label, so distinct ids stay
// distinct without publishing the raw value.
func sarifFindingID(id string) string {
	if id == "" {
		return ""
	}
	if len(id) <= 128 {
		safe := true
		for i := 0; i < len(id); i++ {
			c := id[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z',
				c >= '0' && c <= '9':
			case (c == '.' || c == '_' || c == '-') && i > 0:
			default:
				safe = false
			}
			if !safe {
				break
			}
		}
		// ".." alone is slug-shaped but is a traversal
		// segment as a URI; the i>0 rule already excludes
		// a leading dot, and no slash can appear, so the
		// only remaining dot-run is inert.
		if safe {
			return id
		}
	}
	sum := sha256.Sum256([]byte(id))
	return "finding-" + hex.EncodeToString(sum[:6])
}
