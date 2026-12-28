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
		// Wave12B: sort by the mapped level, so a hand-built
		// "ERROR" severity sorts (and renders) as an error.
		if ea, eb := sarifLevel(a.Severity) == "error",
			sarifLevel(b.Severity) == "error"; ea != eb {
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

	// Lane E 2026-12-23: rules are resolved before
	// results so each result can carry its ruleIndex;
	// exact duplicate rendered results collapse to one,
	// and the fingerprint excludes the level so a
	// warning promoted to an error stays the same alert.
	ruleLevel := map[string]string{}
	for _, issue := range sorted {
		code := sarifRuleID(issue.Code)
		if level := sarifLevel(issue.Severity); ruleLevel[code] != "error" {
			ruleLevel[code] = level
		}
	}
	codes := make([]string, 0, len(ruleLevel))
	for code := range ruleLevel {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	ruleIndexByCode := make(map[string]int, len(codes))
	for i, code := range codes {
		ruleIndexByCode[code] = i
	}

	results := []sarif.Result{}
	seenResult := map[string]bool{}
	for _, issue := range sorted {
		code := sarifRuleID(issue.Code)
		level := sarifLevel(issue.Severity)
		findingID := sarifFindingID(reportableFindingID(strings.TrimSpace(issue.FindingID)))
		location := findingID
		if location == "" {
			location = sarifDocumentLocation
		}
		message := sarifMessage(issue.Message, code)
		dedupeKey := strings.Join(
			[]string{code, level, location, message}, "\x00")
		if seenResult[dedupeKey] {
			continue
		}
		seenResult[dedupeKey] = true
		sum := sha256.Sum256([]byte(strings.Join(
			[]string{code, location, message}, "\x00")))
		ruleIndex := ruleIndexByCode[code]
		results = append(results, sarif.Result{
			RuleID:    code,
			RuleIndex: &ruleIndex,
			Kind:      "fail",
			Level:     level,
			Message:   sarif.Text{Text: message},
			Locations: []sarif.Location{{
				PhysicalLocation: sarif.PhysicalLocation{
					ArtifactLocation: sarif.ArtifactLocation{URI: location},
					Region:           &sarif.Region{StartLine: 1}},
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
				// Lane BD 2026-12-24: a lint issue is
				// not a finding and nothing here checks
				// a pack manifest/signature.
				"isFinding":            false,
				"authenticatedFinding": false,
			},
		})
	}

	rules := []sarif.Rule{}
	for _, code := range codes {
		rules = append(rules, sarif.Rule{
			ID: code,
			// SARIF asks reportingDescriptor.name to be
			// a PascalCase single word (lane E).
			Name: laneESarifRuleName(code),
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
// not, is "warning". Wave12B: the comparison folds case
// and surrounding space, so a hand-built "ERROR" is not
// silently downgraded to a warning. Review 2026-12-28b:
// it also folds disguises (ZWSP/fullwidth) exactly as
// Pass does, so an issue Pass treats as an error cannot
// export to code scanning as a warning.
func sarifLevel(sev IssueSeverity) string {
	if strings.ToLower(strings.TrimSpace(
		normalizeForScan(string(sev)))) == string(SeverityError) {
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
	if out == code {
		return out
	}
	// Wave12B: folding/truncation must not merge distinct
	// hand-built codes into one rule ("Missing Fix!" and
	// "missing_fix" collapsed, and the merged rule took
	// the weaker level). A deterministic hash of the
	// original code keeps them distinct; real lint codes
	// are already in-charset and return verbatim above.
	sum := sha256.Sum256([]byte(code))
	suffix := "-" + hex.EncodeToString(sum[:6])
	if out == "" {
		return "unknown_issue" + suffix
	}
	if len(out) > 128-len(suffix) {
		out = strings.Trim(out[:128-len(suffix)], "_.-")
	}
	return out + suffix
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
	// Lane E 2026-12-23: every placeholder span form
	// ([your ...], <client ...>, ${...}, {{...}}), not
	// only [insert/<insert, can carry a pasted secret.
	if len(secretKindsIn(message)) > 0 ||
		laneESarifPlaceholderSpan(message) {
		return "[redacted]"
	}
	// Wave3A 2026-12-22: ESC/control/bidi content is
	// terminal injection for consumers that print decoded
	// SARIF messages; redact whole (newline/tab stay, they
	// are ordinary multi-line message text).
	if !utf8.ValidString(message) {
		return "[redacted]"
	}
	for _, r := range message {
		// Wave12B: C1 controls (0x9b is CSI), ZWSP/BOM/
		// soft-hyphen/word-joiner and the Arabic letter
		// mark rode through; ZWJ/ZWNJ stay (emoji/scripts).
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f ||
			(r >= 0x80 && r <= 0x9f) ||
			r == 0x00ad || r == 0x061c || r == 0x200b ||
			r == 0x200e || r == 0x200f ||
			(r >= 0x202a && r <= 0x202e) ||
			r == 0x2060 || (r >= 0x2066 && r <= 0x2069) ||
			r == 0xfeff {
			return "[redacted]"
		}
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
