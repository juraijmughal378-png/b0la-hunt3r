// Package existoracle is the existence-oracle analysis over recorded
// traffic: the offline half of the check from the 2026-12-06 extra
// research (round 3, §1), refined in the 2026-12-07 round-4 note.
//
// Before an attacker reads a single foreign object, they map which
// object IDs exist. The map comes free whenever an endpoint's error
// behaviour distinguishes "exists but not yours" from "does not
// exist": 403 for a foreign object + 404 for a missing one is the
// canonical leak (CWE-566). The fix guidance is uniform — collapse
// existence and ownership into one guard with one exit
// (`if (!obj || obj.owner !== caller) return 404`), so the two cases
// are indistinguishable by construction, and RFC 9110 §15.5.4
// sanctions the swap (GitHub's private repositories are the famous
// production precedent). The status is only the coarsest channel:
// different error bodies, or different body lengths, for the same
// status still split the two cases — and detecting the body channel
// requires comparing error responses after dynamic content is
// normalised away, which is a differ job, not a status-code job.
//
// This package measures what recordings already hold. For each
// endpoint template (method + path with ID-shaped segments
// collapsed), it groups the 403/404 responses and asks:
//
//   - status split: does the same template return BOTH 403 and
//     404? If yes, the status alone maps the ID space.
//   - body split: within one status class, do the normalised error
//     bodies differ (differ normalisation strips timestamps, tokens
//     and nonces first)? If yes, the body channel leaks which error
//     variant fired.
//   - cross-class split: is every normalised 403 body different
//     from every normalised 404 body? If yes, the classes stay
//     distinguishable even if the statuses were ever collapsed to
//     one code — the remediation must fix the bodies too, not just
//     the status.
//
// A template with only 404s and one normalised body is reported
// "no_split_observed" — evidence the channel is collapsed for the
// observed class, not proof for the unobserved one. Fewer than two
// error exchanges is "inconclusive": no comparison is possible.
//
// A flag is a signal, not a finding — exactly the xloc/authasym
// rule. It proves a template distinguishes error cases, never that
// a foreign object is enumerable: the full check needs three
// request classes per family (own object, foreign object,
// nonexistent object), and recordings hold the first plus
// incidental errors. The other two are cross-identity probes —
// Week 3 traffic, stopped by the user — so the live half of the
// check stays a Week 4 neighbour, documented here, not built.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Only 403 and 404 are oracle
// classes: 401 is an authentication failure, not an existence
// signal, and other 4xx codes are application errors outside the
// channel. Evidence bodies are normalised AND truncated, so no
// raw response content (and no secret that survived normalisation)
// lands in a report.
package existoracle

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts.
const (
	VerdictStatusSplit  = "status_split"
	VerdictBodySplit    = "body_split"
	VerdictNoSplit      = "no_split_observed"
	VerdictInconclusive = "inconclusive"
)

// maxBodyEvidence is the longest normalised body kept as evidence.
// Error bodies are small; truncation is a belt-and-braces guard so
// a verbose error page can never bloat a report.
const maxBodyEvidence = 200

// isIDShaped reports whether a path segment is an object identifier
// by shape — the same rule ownership uses (numeric, UUID, 24-hex).
func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

// EndpointTemplate renders an exchange's endpoint as
// "METHOD /path/{id}/..." with ID-shaped path segments collapsed
// and the query dropped, so /orders/1043 and /orders/1044 are one
// template. Token-shaped segments fold to "{redacted}"
// (models.FoldPathSegment, wave 9). An unparseable URL
// templates to "METHOD /" — never carried verbatim, so a
// credential in a malformed URL cannot land in a report.
func EndpointTemplate(method, rawURL string) string {
	method = strings.ToUpper(method)
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return method + " /"
	}
	path := parsed.Path
	if path == "" {
		path = "/"
	}
	rawSegments := strings.Split(strings.Trim(path, "/"), "/")
	segments := []string{}
	for _, seg := range rawSegments {
		if seg != "" {
			segments = append(segments, seg)
		}
	}
	for i, seg := range segments {
		if isIDShaped(seg) {
			segments[i] = "{id}"
		} else {
			segments[i] = models.FoldPathSegment(seg)
		}
	}
	return method + " /" + strings.Join(segments, "/")
}

// TemplateAnalysis is the existence-oracle result for one endpoint
// template. Bodies403/Bodies404 hold the DISTINCT normalised error
// bodies seen per class (truncated), in first-seen order — the
// evidence for the body-channel verdicts.
type TemplateAnalysis struct {
	Method          string
	Template        string
	Statuses        map[int]int // error exchanges per status code
	ErrorCount      int
	Identities      []string // first-seen order
	StatusSplit     bool
	BodySplit       bool
	CrossClassSplit bool
	Verdict         string
	Bodies403       []string
	Bodies404       []string
}

// Detail explains the analysis in one sentence.
func (a TemplateAnalysis) Detail() string {
	switch a.Verdict {
	case VerdictStatusSplit:
		detail := fmt.Sprintf("template %q returns both 403 and 404 — the status alone maps which IDs exist (CWE-566)", a.Template)
		if a.CrossClassSplit {
			detail += "; the normalised bodies differ across the two classes too, so collapsing the statuses alone would not close the channel"
		} else {
			detail += "; the normalised bodies are identical across the two classes, so collapsing the statuses to one code would close it"
		}
		return detail
	case VerdictBodySplit:
		return fmt.Sprintf("template %q returns distinguishable error bodies within one status class — the body channel leaks which error variant fired", a.Template)
	case VerdictNoSplit:
		return fmt.Sprintf("template %q shows one normalised error body for the observed class — no split in the recorded errors (the unobserved class is not proven safe)", a.Template)
	default: // VerdictInconclusive
		return fmt.Sprintf("template %q has %d recorded error exchange(s) — too few to compare; foreign-object and nonexistent-object probes (Week 3 traffic) would be needed", a.Template, a.ErrorCount)
	}
}

// StatusCounts returns the per-status counts sorted by status code,
// for deterministic output.
func (a TemplateAnalysis) StatusCounts() [][2]int {
	out := make([][2]int, 0, len(a.Statuses))
	for status, count := range a.Statuses {
		out = append(out, [2]int{status, count})
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

func truncate(s string) string {
	if len(s) > maxBodyEvidence {
		cut := s[:maxBodyEvidence]
		for len(cut) > 0 && !utf8.ValidString(cut) {
			cut = cut[:len(cut)-1]
		}
		return cut + "…"
	}
	return s
}

var longStringValueRe = regexp.MustCompile(`:\s*"[^"]{12,}"`)

// maskEvidence hides long JSON string values in error
// body evidence: a secret riding in an error body must
// not land in a report.
func maskEvidence(s string) string {
	return longStringValueRe.ReplaceAllString(s, `:"{masked}"`)
}

func distinctBodies(bodies []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, b := range bodies {
		// Distinctness on the full normalised body;
		// truncation is evidence display only.
		full := differ.NormalizeBody(b)
		if !seen[full] {
			seen[full] = true
			out = append(out, truncate(maskEvidence(full)))
		}
	}
	return out
}

// Analyze groups the 403/404 exchanges by endpoint template and
// reports the existence-oracle state of each, sorted by template.
// Non-403/404 exchanges are ignored: 401 is authentication, not
// an existence signal, and other statuses are outside the channel.
func Analyze(exchanges []models.Exchange) []TemplateAnalysis {
	grouped := map[string]*TemplateAnalysis{}
	order := []string{}
	for _, ex := range exchanges {
		if ex.Status != 403 && ex.Status != 404 {
			continue
		}
		template := EndpointTemplate(ex.Method, ex.URL)
		analysis, ok := grouped[template]
		if !ok {
			analysis = &TemplateAnalysis{
				Method:   strings.ToUpper(ex.Method),
				Template: template,
				Statuses: map[int]int{},
			}
			grouped[template] = analysis
			order = append(order, template)
		}
		analysis.Statuses[ex.Status]++
		analysis.ErrorCount++
		seen := false
		for _, label := range analysis.Identities {
			if label == ex.IdentityLabel {
				seen = true
				break
			}
		}
		if !seen {
			analysis.Identities = append(analysis.Identities, ex.IdentityLabel)
		}
		if ex.Status == 403 {
			analysis.Bodies403 = append(analysis.Bodies403, ex.ResponseBody)
		} else {
			analysis.Bodies404 = append(analysis.Bodies404, ex.ResponseBody)
		}
	}

	sort.Strings(order)
	out := make([]TemplateAnalysis, 0, len(order))
	for _, template := range order {
		a := grouped[template]
		a.Bodies403 = distinctBodies(a.Bodies403)
		a.Bodies404 = distinctBodies(a.Bodies404)
		_, has403 := a.Statuses[403]
		_, has404 := a.Statuses[404]
		a.StatusSplit = has403 && has404
		a.BodySplit = len(a.Bodies403) > 1 || len(a.Bodies404) > 1
		if has403 && has404 {
			shared := false
			for _, b403 := range a.Bodies403 {
				for _, b404 := range a.Bodies404 {
					if b403 == b404 {
						shared = true
					}
				}
			}
			a.CrossClassSplit = !shared
		}
		switch {
		case a.ErrorCount < 2:
			a.Verdict = VerdictInconclusive
		case a.StatusSplit:
			a.Verdict = VerdictStatusSplit
		case a.BodySplit:
			a.Verdict = VerdictBodySplit
		default:
			a.Verdict = VerdictNoSplit
		}
		out = append(out, *a)
	}
	return out
}
