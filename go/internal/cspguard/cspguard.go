// Package cspguard inventories Content-Security-Policy
// quality in recorded traffic: not whether a policy
// exists, but whether it would actually stop injected
// script.
//
// Why it matters: CSP is the browser-side backstop when
// output encoding fails, but the common deployments
// defeat themselves — script-src 'unsafe-inline' permits
// exactly the injected inline script CSP exists to block,
// 'unsafe-eval' reopens string-to-code execution, a
// wildcard or data:/blob: script source lets an attacker
// supply the script from anywhere, and a report-only
// policy enforces nothing at all. The 2026 baseline is a
// nonce/hash-based script-src with 'strict-dynamic',
// object-src 'none', base-uri and frame-ancestors set.
//
// The policy value is never recorded (it carries script
// nonces): the recorder stores a directive-category
// shape computed at capture (models.CSPShape, 2026-12-13).
// Meta-delivered policies in recorded HTML are parsed
// from the body the same way. A nonce/hash source makes
// browsers ignore 'unsafe-inline' for that directive, so
// unsafe-inline beside a nonce is NOT judged loud — that
// is the documented strict-policy fallback shape.
//
// Verdicts:
//   - cspguard_missing_on_html (loud): HTML response,
//     headers captured, no CSP header and no meta policy.
//   - cspguard_report_only_only (loud): only a
//     Content-Security-Policy-Report-Only header —
//     violations are reported, nothing is blocked.
//   - cspguard_script_unsafe_inline (loud): effective
//     script policy allows 'unsafe-inline' with no
//     nonce/hash to supersede it.
//   - cspguard_script_unsafe_eval (loud): 'unsafe-eval'
//     in the effective script policy.
//   - cspguard_script_wildcard (loud): * in the
//     effective script policy.
//   - cspguard_script_data_blob (loud): data: or blob:
//     script sources.
//   - cspguard_object_src_unset (quiet): object-src not
//     'none' (plugin/object injection surface).
//   - cspguard_base_uri_unset (quiet): no base-uri
//     (base-tag hijack surface).
//   - cspguard_frame_ancestors_unset (quiet): no
//     frame-ancestors (headerpolicy judges framing
//     headers; this sizes the CSP-side gap).
//   - cspguard_meta_only (quiet): policy delivered by
//     meta tag only — frame-ancestors/reporting cannot
//     be expressed there.
//   - cspguard_strong_shape (quiet): nonce/hash or
//     strict-dynamic script policy, no unsafe shapes,
//     object-src 'none', base-uri and frame-ancestors
//     set — the good shape.
//   - cspguard_unjudgeable (quiet): headers not captured
//     and no meta policy — the blind spot, sized.
//
// Signals, not findings: a missing CSP on a JSON API or
// a deliberate unsafe-inline for a legacy widget may be
// an accepted trade-off; the oracle confirms impact.
package cspguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictMissingOnHTML       = "cspguard_missing_on_html"
	VerdictReportOnlyOnly      = "cspguard_report_only_only"
	VerdictScriptUnsafeInline  = "cspguard_script_unsafe_inline"
	VerdictScriptUnsafeEval    = "cspguard_script_unsafe_eval"
	VerdictScriptWildcard      = "cspguard_script_wildcard"
	VerdictScriptDataBlob      = "cspguard_script_data_blob"
	VerdictObjectSrcUnset      = "cspguard_object_src_unset"
	VerdictBaseURIUnset        = "cspguard_base_uri_unset"
	VerdictFrameAncestorsUnset = "cspguard_frame_ancestors_unset"
	VerdictMetaOnly            = "cspguard_meta_only"
	VerdictStrongShape         = "cspguard_strong_shape"
	VerdictUnjudgeable         = "cspguard_unjudgeable"
)

const maxBodyScan = 256 * 1024

var htmlSniffRe = regexp.MustCompile(`(?is)^\x{feff}?\s*(?:<!--.*?-->\s*)?(?:<\?xml[^>]*\?>\s*)?(?:<!doctype\s+html(?:\s|>)|<(?:html|head|body)(?:\s|>|$))`)

// Entry is one aggregated cspguard signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	seen := map[string]bool{}
	cleanIDs := []string{}
	for _, id := range e.Identities {
		if cleaned := cleanIdentity(id); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			cleanIDs = append(cleanIDs, cleaned)
		}
	}
	ids := strings.Join(cleanIDs, ", ")
	method := cleanMethod(e.Method)
	if method == "" {
		method = "{redacted}"
	}
	template := displayTemplate(e.Template)
	// The switch below formats method/template, not the
	// raw fields, so a hand-built entry cannot leak a
	// credential recorded as either.
	e.Method, e.Template = method, template
	switch e.Verdict {
	case VerdictMissingOnHTML:
		return fmt.Sprintf("%s %s serves HTML with no Content-Security-Policy (header or meta) — injected script has no browser-side backstop; %d hit(s), identities %s, statuses %v — signal only: confirm the page renders user content; fix if it does: nonce-based script-src with 'strict-dynamic', object-src 'none', base-uri 'self'",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictReportOnlyOnly:
		return fmt.Sprintf("%s %s sends CSP report-only with no enforcing policy — violations are reported, nothing is blocked; %d hit(s), identities %s, statuses %v — signal only: confirm the report-only trial has an enforcement date; fix if stale: promote to Content-Security-Policy",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictScriptUnsafeInline:
		return fmt.Sprintf("%s %s CSP allows 'unsafe-inline' scripts with no nonce/hash to supersede it — injected inline script executes; %d hit(s), identities %s, statuses %v — signal only: confirm no legacy widget forces it; fix if not: per-response nonce + 'strict-dynamic'",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictScriptUnsafeEval:
		return fmt.Sprintf("%s %s CSP allows 'unsafe-eval' — string-to-code execution (eval/Function) stays open to injected content; %d hit(s), identities %s, statuses %v — signal only: identify the dependency needing eval; fix: remove 'unsafe-eval' or replace that dependency",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictScriptWildcard:
		return fmt.Sprintf("%s %s CSP script policy contains a wildcard source — script may load from any origin; %d hit(s), identities %s, statuses %v — signal only: confirm the wildcard is not a staging leftover; fix if not: enumerate script origins or use nonces",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictScriptDataBlob:
		return fmt.Sprintf("%s %s CSP allows data:/blob: script sources — attacker-supplied script URLs execute in page origin; %d hit(s), identities %s, statuses %v — signal only: confirm a first-party feature needs it; fix if not: drop data:/blob: from script-src",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictObjectSrcUnset:
		return fmt.Sprintf("%s %s CSP does not set object-src 'none'; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictBaseURIUnset:
		return fmt.Sprintf("%s %s CSP sets no base-uri — an injected base tag can re-root relative URLs; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictFrameAncestorsUnset:
		return fmt.Sprintf("%s %s CSP sets no frame-ancestors; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictMetaOnly:
		return fmt.Sprintf("%s %s delivers CSP by meta tag only — frame-ancestors and reporting cannot be expressed there; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictStrongShape:
		return fmt.Sprintf("%s %s serves a strong CSP shape (nonce/hash or strict-dynamic scripts, object-src 'none', base-uri and frame-ancestors set); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s CSP unjudgeable — headers were not captured and no meta policy is present; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories CSP quality in served responses,
// loud first, then method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool) {
		method := cleanMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if id := cleanIdentity(ex.IdentityLabel); id != "" {
			g.identities[id] = true
		}
		g.statuses[ex.Status] = true
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		template := templateOf(ex.URL)
		html := isHTML(ex, body)

		var headerShape *models.CSPShape
		sawShapedCSP := false
		shapeSeeded := false
		reportOnly := false
		for _, h := range ex.ResponseHeaders {
			if !h.Present {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(h.Name)) {
			case "content-security-policy":
				if h.CSP != nil {
					sawShapedCSP = true
					if headerShape == nil || shapeSeeded {
						shapeSeeded = false
						shape := *h.CSP
						headerShape = &shape
					} else {
						merged := models.MergeCSPShapes(*headerShape, *h.CSP)
						headerShape = &merged
					}
				} else if headerShape == nil && !sawShapedCSP {
					// Policy present, shape not captured
					// (pre-2026-12-13 recording): presence
					// is known, quality is not. A later
					// shaped header replaces this seed;
					// a shape-less header after a shaped
					// one changes nothing (order must not
					// decide the verdict — coverage
					// review 2026-12-13).
					headerShape = &models.CSPShape{}
					shapeSeeded = true
				}
			case "content-security-policy-report-only":
				reportOnly = true
			}
		}

		// Meta markup in a body served as a non-HTML type
		// is data, not a delivered policy (wave 40).
		var metaShape models.CSPShape
		hasMeta := false
		if !explicitNonHTML(ex) {
			metaShape, hasMeta = metaPolicy(body)
		}

		switch {
		case headerShape != nil && !sawShapedCSP:
			// Enforcing policy present, shape not
			// captured (pre-2026-12-13 recording):
			// presence is known, quality is not, and
			// a meta beside it intersects with an
			// unknown policy — no gap is claimable
			// (hardening 2026-12-19).
		case headerShape != nil:
			shape := *headerShape
			if hasMeta {
				// Browsers enforce header and meta
				// policies together (intersection);
				// judging the header alone flagged a
				// weak header a strong meta already
				// neutralised (hardening 2026-12-16).
				shape = models.MergeCSPShapes(shape, metaShape)
			}
			judgeShape(ex, template, shape, add)
		case hasMeta:
			add(ex, template, VerdictMetaOnly, false)
			judgeShape(ex, template, metaShape, add)
		case reportOnly:
			add(ex, template, VerdictReportOnlyOnly, true)
		case ex.ResponseHeaders == nil:
			if html {
				add(ex, template, VerdictUnjudgeable, false)
			}
		default:
			if html {
				add(ex, template, VerdictMissingOnHTML, true)
			}
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

func judgeShape(ex models.Exchange, template string, shape models.CSPShape,
	add func(models.Exchange, string, string, bool)) {
	unsafeInline := shape.ScriptUnsafeInline && !shape.ScriptNonceOrHash
	if unsafeInline {
		add(ex, template, VerdictScriptUnsafeInline, true)
	}
	if shape.ScriptUnsafeEval {
		add(ex, template, VerdictScriptUnsafeEval, true)
	}
	if shape.ScriptWildcard {
		add(ex, template, VerdictScriptWildcard, true)
	}
	if shape.ScriptDataBlob {
		add(ex, template, VerdictScriptDataBlob, true)
	}
	if !shape.ObjectSrcNone {
		add(ex, template, VerdictObjectSrcUnset, false)
	}
	if !shape.BaseURISet {
		add(ex, template, VerdictBaseURIUnset, false)
	}
	if !shape.FrameAncestorsSet {
		add(ex, template, VerdictFrameAncestorsUnset, false)
	}
	strong := (shape.ScriptNonceOrHash || shape.ScriptStrictDynamic) &&
		!unsafeInline && !shape.ScriptUnsafeEval &&
		!shape.ScriptWildcard && !shape.ScriptDataBlob &&
		shape.ObjectSrcNone && shape.BaseURISet && shape.FrameAncestorsSet
	if strong {
		add(ex, template, VerdictStrongShape, false)
	}
}

// metaPolicy extracts every meta-delivered CSP from
// recorded HTML and returns their merged shape. Browsers
// enforce all delivered policies together, so multiple
// meta policies intersect exactly like duplicate headers;
// an empty or malformed meta must not hide a later real
// one. Only real meta elements count: commented-out,
// raw-text (script/style/textarea/title/noscript),
// template, foreign-content and quoted-attribute
// spellings enforce nothing (hardening 2026-12-16,
// wave 40).
func metaPolicy(body string) (models.CSPShape, bool) {
	if !strings.Contains(asciiLower(body), "<meta") {
		return models.CSPShape{}, false
	}
	var merged models.CSPShape
	found := false
	scanTags(body, func(tag htmlTag) {
		if tag.name != "meta" {
			return
		}
		if !strings.EqualFold(strings.TrimSpace(tag.attrs["http-equiv"]),
			"content-security-policy") {
			return
		}
		content := tag.attrs["content"]
		if strings.TrimSpace(content) == "" {
			return
		}
		shape := models.ParseCSPShape(content)
		// frame-ancestors cannot be expressed in a meta
		// policy; browsers ignore it there, so it must
		// not earn the strong shape or close the gap.
		shape.FrameAncestorsSet = false
		if !found {
			merged = shape
			found = true
		} else {
			merged = models.MergeCSPShapes(merged, shape)
		}
	})
	return merged, found
}

// explicitNonHTML reports whether a captured content type
// says this body is not an HTML document.
func explicitNonHTML(ex models.Exchange) bool {
	ct, ok := models.HeaderValue(ex.ResponseHeaders, "content-type")
	if !ok {
		return false
	}
	essence, _, _ := strings.Cut(ct, ";")
	return !strings.EqualFold(strings.TrimSpace(essence), "text/html")
}

func isHTML(ex models.Exchange, body string) bool {
	if ct, ok := models.HeaderValue(ex.ResponseHeaders, "content-type"); ok {
		// The media-type essence decides: a parameter
		// mentioning text/html, or text/htmlx, is not an
		// HTML page (hardening 2026-12-16).
		essence, _, _ := strings.Cut(ct, ";")
		return strings.EqualFold(strings.TrimSpace(essence), "text/html")
	}
	return htmlSniffRe.MatchString(body)
}

func templateOf(raw string) string {
	// Browsers treat backslash as a path separator in
	// special-scheme URLs; the recorded spelling must
	// template as the route it served.
	u, err := url.Parse(strings.ReplaceAll(raw, "\\", "/"))
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		parts = append(parts, displaySegment(seg))
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// displayTemplate scrubs a stored template segment by
// segment for Detail, so hand-built entries get the same
// treatment as Analyze output.
func displayTemplate(template string) string {
	if template == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(template, "/") {
		if seg == "" {
			continue
		}
		parts = append(parts, displaySegment(seg))
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

var credentialSegmentNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"secret": true, "token": true, "apikey": true,
	"api-key": true, "auth": true, "session": true,
	"sid": true, "csrf": true, "otp": true,
	"credential": true, "authorization": true,
	"user": true, "username": true, "root": true,
}

// displaySegment renders one path segment for a template:
// lookalikes fold, secret/credential-bearing and over-long
// segments redact, identifier spellings (bare, prefixed,
// signed, colon sub-action, extension) fold to {id} forms,
// and ordinary route structure survives.
func displaySegment(seg string) string {
	seg = foldLookalikes(seg)
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") &&
		len(seg) > 2 {
		inner := seg[1 : len(seg)-1]
		if containsSecretShape(inner) ||
			models.IsTokenPathSegment(inner) {
			return "{redacted}"
		}
		if isIDShaped(inner) {
			return "{id}"
		}
		return seg
	}
	if name, _, ok := strings.Cut(seg, "="); ok &&
		credentialSegmentNames[strings.ToLower(name)] {
		return strings.ToLower(name) + "={redacted}"
	}
	if name, _, ok := strings.Cut(seg, ":"); ok &&
		credentialSegmentNames[strings.ToLower(name)] {
		return "{redacted}"
	}
	if containsSecretShape(seg) {
		return "{redacted}"
	}
	if folded, ok := foldIDSegment(seg); ok {
		return folded
	}
	return cleanSegment(models.FoldPathSegment(seg))
}

// foldIDSegment folds identifier spellings the bare
// numeric/UUID/ObjectId rule misses: signed numbers,
// prefixed sequential IDs (usr_41, doc-9), and an ID with
// a colon sub-action or file extension (42:cancel,
// 42.json), keeping the route shape around the value.
func foldIDSegment(seg string) (string, bool) {
	if isIDShaped(seg) {
		return "{id}", true
	}
	if len(seg) > 1 && (seg[0] == '-' || seg[0] == '+') &&
		isAllDigits(seg[1:]) {
		return "{id}", true
	}
	if left, right, ok := strings.Cut(seg, ":"); ok &&
		right != "" && isIDShaped(left) {
		return "{id}:" + right, true
	}
	if i := strings.LastIndex(seg, "."); i > 0 &&
		isAllDigits(seg[:i]) && isAllLetters(seg[i+1:]) {
		return "{id}." + seg[i+1:], true
	}
	if i := strings.LastIndexAny(seg, "-_"); i > 0 &&
		isAllDigits(seg[i+1:]) && hasLetter(seg[:i]) {
		return seg[:i+1] + "{id}", true
	}
	return "", false
}

func isAllLetters(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return s != ""
}

func hasLetter(s string) bool {
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return true
		}
	}
	return false
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
