// Package contenttypeguard inventories declared
// Content-Type versus body-shape agreement in recorded
// responses.
//
// Why it matters: when the declared type and the body
// disagree, the browser's sniffer decides — and it can
// be talked into rendering attacker-influenced bytes as
// HTML. HTML-shaped bytes served as text/plain or an
// image type are the classic stored-XSS-by-upload shape
// (safe only while X-Content-Type-Options: nosniff
// holds everywhere); JSON or plain text served as
// text/html renders as a page, turning API error bodies
// into markup. A text type with no charset leaves the
// encoding to sniffing as well (charsetguard judges the
// charset value itself).
//
// Content-Type is on the recorder's value allowlist, so
// its recorded value is judged. Limitation, stated
// plainly: without captured headers (ResponseHeaders
// nil = not captured) the declared type is unjudgeable
// and the exchange is skipped — never read as "missing".
// A present-but-valueless content-type record (value
// dropped as over-long at capture) is likewise skipped.
//
// Verdicts:
//   - contenttypeguard_html_body_non_html_type (loud):
//     HTML/SVG-shaped body declared as a non-HTML type.
//   - contenttypeguard_non_html_body_html_type (loud):
//     JSON/text/XML-shaped body declared text/html.
//   - contenttypeguard_missing_content_type (quiet):
//     headers captured, no Content-Type present.
//   - contenttypeguard_missing_charset (quiet): text/*
//     type with no charset parameter.
//   - contenttypeguard_declared_sniffed_mismatch
//     (quiet): declared and sniffed categories disagree
//     in a non-HTML way (e.g. JSON as text/plain).
//   - contenttypeguard_type_matches_body (quiet):
//     declared category matches the body shape — the
//     good shape (suppressed when charset is missing).
//
// Only type categories are recorded — never raw header
// parameters or body bytes. Signals, not findings: a
// mismatch behind nosniff and a strict CSP may be safe.
package contenttypeguard

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictHTMLBodyNonHTMLType = "contenttypeguard_html_body_non_html_type"
	VerdictNonHTMLBodyHTMLType = "contenttypeguard_non_html_body_html_type"
	VerdictMissingContentType  = "contenttypeguard_missing_content_type"
	VerdictMissingCharset      = "contenttypeguard_missing_charset"
	VerdictDeclaredMismatch    = "contenttypeguard_declared_sniffed_mismatch"
	VerdictTypeMatchesBody     = "contenttypeguard_type_matches_body"
)

// maxBodyScan bounds the body sniffed per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated contenttypeguard signal.
// Shapes carries "declared->sniffed" categories only.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictHTMLBodyNonHTMLType:
		return fmt.Sprintf("%s %s served an HTML-shaped body under a non-HTML content type (%s) — content sniffing can render it as a page (stored-XSS-by-upload shape); %d hit(s), identities %s, statuses %v — signal only: nosniff may already neutralise it; fix if confirmed: serve user content from a separate origin with nosniff and an attachment disposition",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictNonHTMLBodyHTMLType:
		return fmt.Sprintf("%s %s served a non-HTML body as text/html (%s) — API/error bytes render as markup; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: declare the real content type",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMissingContentType:
		return fmt.Sprintf("%s %s served a response with no Content-Type (%s) — the browser sniffs the type itself; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictMissingCharset:
		return fmt.Sprintf("%s %s served a text type with no charset parameter (%s) — encoding is left to sniffing; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDeclaredMismatch:
		return fmt.Sprintf("%s %s served a body whose shape disagrees with the declared content type (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s served a content type matching the body shape (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories content-type/body agreement in
// recorded responses, loud first, then method, template
// and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, shape string) {
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				shapes:     map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		g.identities[ex.IdentityLabel] = true
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		if ex.ResponseHeaders == nil {
			continue // declared type unjudgeable
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if strings.TrimSpace(body) == "" {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		sniffed := sniffCategory(body)

		ct, hasValue := models.HeaderValue(ex.ResponseHeaders, "content-type")
		if !hasValue {
			if models.HasHeader(ex.ResponseHeaders, "content-type") {
				continue // present, value unrecorded: unjudgeable
			}
			add(ex, template, VerdictMissingContentType, false,
				"declared:absent->"+sniffed)
			continue
		}
		declared := declaredCategory(ct)
		shape := declared + "->" + sniffed
		missingCharset := isTextType(ct) && !hasCharsetParam(ct)

		loud := false
		switch {
		case (sniffed == "html" && declared != "html") ||
			(sniffed == "svg" && declared != "svg"):
			add(ex, template, VerdictHTMLBodyNonHTMLType, true, shape)
			loud = true
		case declared == "html" &&
			(sniffed == "json" || sniffed == "text" || sniffed == "xml"):
			add(ex, template, VerdictNonHTMLBodyHTMLType, true, shape)
			loud = true
		}
		if missingCharset {
			add(ex, template, VerdictMissingCharset, false, shape)
		}
		if loud {
			continue
		}
		switch {
		case compatible(declared, sniffed):
			if !missingCharset {
				add(ex, template, VerdictTypeMatchesBody, false, shape)
			}
		case declared == "other" || sniffed == "binary" || sniffed == "text":
			// Unknown declared types and generic text /
			// binary bodies prove no disagreement.
		default:
			add(ex, template, VerdictDeclaredMismatch, false, shape)
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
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

// declaredCategory buckets a recorded content type.
// Only known categories are named; anything else is
// "other" so planted header text is never recorded.
func declaredCategory(contentType string) string {
	mt := mediaTypeOf(contentType)
	switch {
	case mt == "text/html" || mt == "application/xhtml+xml":
		return "html"
	case mt == "image/svg+xml":
		return "svg"
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		return "json"
	case mt == "application/xml" || mt == "text/xml" ||
		strings.HasSuffix(mt, "+xml"):
		return "xml"
	case strings.HasPrefix(mt, "image/"):
		return "image"
	case mt == "application/pdf":
		return "pdf"
	case mt == "application/zip" || mt == "application/gzip" ||
		mt == "application/x-tar":
		return "archive"
	case mt == "text/javascript" || mt == "application/javascript":
		return "script"
	case mt == "text/css":
		return "style"
	case mt == "text/plain" || mt == "text/csv" ||
		strings.HasPrefix(mt, "text/"):
		return "text"
	case mt == "application/octet-stream":
		return "octet-stream"
	default:
		return "other"
	}
}

func mediaTypeOf(contentType string) string {
	mt, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(mt))
}

func isTextType(contentType string) bool {
	return strings.HasPrefix(mediaTypeOf(contentType), "text/")
}

func hasCharsetParam(contentType string) bool {
	_, params, _ := strings.Cut(contentType, ";")
	for _, p := range strings.Split(params, ";") {
		name, value, ok := strings.Cut(p, "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "charset") &&
			strings.Trim(strings.TrimSpace(value), `"`) != "" {
			return true
		}
	}
	return false
}

// sniffCategory classifies the body shape: html, svg,
// json, xml, image, pdf, archive, text or binary.
func sniffCategory(body string) string {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	switch {
	case strings.HasPrefix(trimmed, "\x89PNG"),
		strings.HasPrefix(trimmed, "\xff\xd8\xff"),
		strings.HasPrefix(trimmed, "GIF8"):
		return "image"
	case strings.HasPrefix(trimmed, "%PDF-"):
		return "pdf"
	case strings.HasPrefix(trimmed, "PK\x03\x04"):
		return "archive"
	}
	head := trimmed
	if len(head) > 1024 {
		head = head[:1024]
	}
	lower := strings.ToLower(head)
	switch {
	case strings.HasPrefix(lower, "<!doctype html"),
		strings.HasPrefix(lower, "<html"),
		strings.HasPrefix(lower, "<head"),
		strings.HasPrefix(lower, "<body"),
		strings.HasPrefix(lower, "<script"),
		strings.Contains(lower, "<html ") || strings.Contains(lower, "<html>"),
		hasHTMLTagPrefix(lower):
		// Fragment bodies (a bare <form>, <a>, <iframe>…)
		// are HTML too — calibration 2026-12-14 caught
		// them sniffed as xml/text under text/html.
		return "html"
	case strings.HasPrefix(lower, "<svg") ||
		(strings.HasPrefix(lower, "<?xml") && strings.Contains(lower, "<svg")):
		return "svg"
	case strings.HasPrefix(lower, "<?xml"):
		return "xml"
	case strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "["):
		if json.Valid([]byte(trimmed)) || looksJSONish(trimmed) {
			return "json"
		}
		return "text"
	case strings.HasPrefix(lower, "<"):
		return "xml"
	}
	if !utf8.ValidString(trimmed) || hasControlBytes(trimmed) {
		return "binary"
	}
	return "text"
}

// hasHTMLTagPrefix reports whether the body opens with a
// known HTML element tag (fragment shape).
func hasHTMLTagPrefix(lower string) bool {
	for _, tag := range []string{"<form", "<a ", "<a>", "<iframe",
		"<div", "<span", "<p>", "<p ", "<table", "<ul", "<ol",
		"<input", "<button", "<img", "<link", "<meta", "<title",
		"<h1", "<h2", "<h3", "<section", "<article", "<nav",
		"<header", "<footer", "<main", "<label", "<select",
		"<textarea", "<video", "<audio", "<canvas", "<base"} {
		if strings.HasPrefix(lower, tag) {
			return true
		}
	}
	return false
}

// looksJSONish covers bodies truncated by the scan cap:
// a JSON opener with JSON punctuation early on.
func looksJSONish(s string) bool {
	head := s
	if len(head) > 512 {
		head = head[:512]
	}
	return strings.Contains(head, `":`) || strings.HasPrefix(s, "[{") ||
		strings.HasPrefix(s, "[]") || strings.HasPrefix(s, "{}")
}

func hasControlBytes(s string) bool {
	for i := 0; i < len(s) && i < 512; i++ {
		if s[i] < 0x09 || (s[i] > 0x0d && s[i] < 0x20) {
			return true
		}
	}
	return false
}

// compatible reports whether declared and sniffed
// categories agree, allowing text bodies under script /
// style / text types and anything under octet-stream.
func compatible(declared, sniffed string) bool {
	if declared == sniffed {
		return true
	}
	switch declared {
	case "script", "style", "text":
		return sniffed == "text"
	case "octet-stream":
		return sniffed == "binary" || sniffed == "archive" ||
			sniffed == "image" || sniffed == "pdf"
	case "xml":
		return sniffed == "svg"
	}
	return false
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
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
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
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
