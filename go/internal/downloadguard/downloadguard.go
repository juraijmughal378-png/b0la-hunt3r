// Package downloadguard inventories download shapes in
// recorded traffic: <a download> links in served HTML
// and attachment-like responses.
//
// Why it matters: the download attribute is honoured
// only same-origin — a cross-origin download link does
// not download, it navigates, which is a phishing /
// drive-by shape when the page promised a file; an http
// download target from an https page downgrades the
// file transfer to cleartext; a javascript:/data: href
// wearing a download attribute is never a file. On the
// response side, an attachment-like content type
// (octet-stream, archives, installers) served with no
// Content-Disposition leaves the browser to sniff and
// decide inline-vs-save itself.
//
// Limitation, stated plainly: Content-Disposition is
// NOT on the recorder's value allowlist (its filename
// parameter can carry private names), so recordings
// carry its presence only. This module can therefore
// never tell attachment from inline, and never records
// a filename; "disposition present" is inventoried as
// the covered shape, not proof of attachment. Likewise
// the response-side verdicts need captured headers:
// ResponseHeaders nil means not captured, so they are
// unjudgeable and skipped, never read as "absent".
// Content-Type IS allowlisted, so its value is judged.
//
// Verdicts:
//   - downloadguard_dangerous_scheme_download (loud):
//     download link whose href scheme is javascript:,
//     data:, vbscript: or file:.
//   - downloadguard_download_downgrade (loud): https
//     page, http download target.
//   - downloadguard_attachment_like_no_disposition
//     (loud): attachment-like content type, headers
//     captured, no Content-Disposition present.
//   - downloadguard_cross_origin_download (quiet):
//     download attribute on a cross-origin href —
//     browsers ignore the attribute and navigate.
//   - downloadguard_disposition_present (quiet):
//     Content-Disposition present on the response
//     (presence only; see limitation above).
//   - downloadguard_same_origin_download (quiet):
//     same-origin/relative download link — the shape
//     browsers actually honour.
//
// Only relation and content-type categories are
// recorded — never hrefs, hosts or filenames. Signals,
// not findings.
package downloadguard

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictDangerousSchemeDownload = "downloadguard_dangerous_scheme_download"
	VerdictDownloadDowngrade       = "downloadguard_download_downgrade"
	VerdictAttachmentNoDisposition = "downloadguard_attachment_like_no_disposition"
	VerdictCrossOriginDownload     = "downloadguard_cross_origin_download"
	VerdictDispositionPresent      = "downloadguard_disposition_present"
	VerdictSameOriginDownload      = "downloadguard_same_origin_download"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

var linkRe = regexp.MustCompile(`(?is)<(?:a|area)\b(?:[^>"']|"[^"]*"|'[^']*')*>`)

// attachmentLikeTypes are content types whose payload is
// a file to save, not a document to render. PDF and
// images are deliberately absent: inline rendering is
// their normal shape.
var attachmentLikeTypes = map[string]string{
	"application/octet-stream":                      "octet-stream",
	"application/zip":                               "archive",
	"application/x-zip-compressed":                  "archive",
	"application/gzip":                              "archive",
	"application/x-gzip":                            "archive",
	"application/x-tar":                             "archive",
	"application/x-7z-compressed":                   "archive",
	"application/x-rar-compressed":                  "archive",
	"application/x-msdownload":                      "installer",
	"application/x-msdos-program":                   "installer",
	"application/vnd.microsoft.portable-executable": "installer",
	"application/x-apple-diskimage":                 "installer",
	"application/vnd.debian.binary-package":         "installer",
	"application/x-sh":                              "script-file",
	"application/x-executable":                      "installer",
}

// Entry is one aggregated downloadguard signal. Shapes
// carries relation / content-type categories only.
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
	case VerdictDangerousSchemeDownload:
		return fmt.Sprintf("%s %s carries a download link with a dangerous href scheme (%s) — never a file download; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: link the real file over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDownloadDowngrade:
		return fmt.Sprintf("%s %s carries a download link that downgrades https to http (%s) — the file transfers in cleartext and can be swapped in transit; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: serve downloads over https",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictAttachmentNoDisposition:
		return fmt.Sprintf("%s %s served an attachment-like content type (%s) with no Content-Disposition — the browser sniffs and decides inline-vs-save itself; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: send Content-Disposition: attachment with a safe filename",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCrossOriginDownload:
		return fmt.Sprintf("%s %s carries a download attribute on a cross-origin href (%s) — browsers ignore it and navigate instead of downloading; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictDispositionPresent:
		return fmt.Sprintf("%s %s served a response with Content-Disposition present (%s) — presence only is recorded, attachment-vs-inline cannot be told from the recording; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s carries a same-origin download link (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories download shapes in recorded
// responses, loud first, then method, template and
// verdict.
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
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		// Response side: judgeable only when headers
		// were captured (nil = not captured).
		if ex.ResponseHeaders != nil {
			ct, hasCT := models.HeaderValue(ex.ResponseHeaders, "content-type")
			category := ""
			if hasCT {
				category = attachmentLikeTypes[mediaTypeOf(ct)]
			}
			disposition := models.HasHeader(ex.ResponseHeaders, "content-disposition")
			switch {
			case disposition:
				shape := "disposition:present"
				if category != "" {
					shape += "+" + category
				}
				add(ex, template, VerdictDispositionPresent, false, shape)
			case category != "":
				add(ex, template, VerdictAttachmentNoDisposition, true,
					"content-type:"+category)
			}
		}

		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		body = stripHTMLComments(body)
		if !strings.Contains(strings.ToLower(body), "download") {
			continue
		}
		for _, tag := range linkRe.FindAllString(body, -1) {
			attrs := parseAttrs(tag)
			if _, ok := attrs["download"]; !ok {
				continue
			}
			href, ok := attrs["href"]
			if !ok || strings.TrimSpace(href) == "" {
				continue
			}
			verdict, loud, shape := classifyLink(page, href)
			if verdict != "" {
				add(ex, template, verdict, loud, shape)
			}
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

func classifyLink(page *url.URL, href string) (verdict string, loud bool, shape string) {
	ref, err := url.Parse(normalizeRef(href))
	if err != nil {
		return "", false, ""
	}
	switch strings.ToLower(ref.Scheme) {
	case "javascript", "data", "vbscript", "file":
		return VerdictDangerousSchemeDownload, true,
			"href:" + strings.ToLower(ref.Scheme) + "-scheme"
	case "", "http", "https":
	default:
		// mailto:, tel: and friends with a download
		// attribute are inert noise, not a download.
		return "", false, ""
	}
	resolved := page.ResolveReference(ref)
	sameOrigin := sameOriginURL(page, resolved)
	switch {
	case strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http"):
		return VerdictDownloadDowngrade, true, "href:http-downgrade"
	case sameOrigin:
		return VerdictSameOriginDownload, false, "href:same-origin"
	default:
		return VerdictCrossOriginDownload, false, "href:cross-origin"
	}
}

// mediaTypeOf returns the lower-cased media type without
// parameters.
func mediaTypeOf(contentType string) string {
	mt, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(mt))
}

// attrRe matches one attribute: exact name, then a
// double-quoted, single-quoted or unquoted value, or no
// value at all. Anchoring to start/whitespace/solidus and
// consuming quoted values whole keeps attribute lookalikes
// inside a quoted title inert (hardening 2026-12-16).
var attrRe = regexp.MustCompile(`(?is)(?:^|[\s/])([a-zA-Z][a-zA-Z0-9:_-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?`)

// parseAttrs returns a tag's attributes, first occurrence
// winning as in HTML parsing, values entity-decoded as
// browsers decode them before use. Presence of a bare
// attribute is recorded with an empty value.
func parseAttrs(tag string) map[string]string {
	attrs := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(tag, -1) {
		name := strings.ToLower(m[1])
		if _, dup := attrs[name]; dup {
			continue
		}
		value := m[2]
		if value == "" {
			value = m[3]
		}
		if value == "" {
			value = m[4]
		}
		attrs[name] = html.UnescapeString(value)
	}
	return attrs
}

// stripHTMLComments removes <!-- ... --> spans (an
// unterminated comment swallows the rest, as in a browser)
// so commented-out markup is not inventoried as served.
func stripHTMLComments(body string) string {
	for {
		start := strings.Index(body, "<!--")
		if start < 0 {
			return body
		}
		end := strings.Index(body[start+4:], "-->")
		if end < 0 {
			return body[:start]
		}
		body = body[:start] + body[start+4+end+3:]
	}
}

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(ref)
	ref = strings.Trim(ref, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	lower := strings.ToLower(ref)
	special := strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:")
	if len(ref) >= 2 && (ref[0] == '/' || ref[0] == '\\') && (ref[1] == '/' || ref[1] == '\\') {
		special = true
		ref = "//" + ref[2:]
	}
	if special {
		head, tail := ref, ""
		if i := strings.IndexAny(ref, "?#"); i >= 0 {
			head, tail = ref[:i], ref[i:]
		}
		ref = strings.ReplaceAll(head, "\\", "/") + tail
	}
	return ref
}

// sameOriginURL reports whether two URLs share scheme and
// host once default ports (https :443, http :80, leading
// zeros included) are folded away.
func sameOriginURL(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		normalizedPort(a) == normalizedPort(b)
}

func normalizedPort(u *url.URL) string {
	port := strings.TrimLeft(u.Port(), "0")
	if u.Port() != "" && port == "" {
		port = "0"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if port == "" || port == "443" {
			return ""
		}
	case "http":
		if port == "" || port == "80" {
			return ""
		}
	}
	return port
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
