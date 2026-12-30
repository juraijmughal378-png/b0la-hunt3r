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
	"net/url"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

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
	ids := reviewDetailIDs(e.Identities)
	shapes := strings.Join(reviewScrubNames(e.Shapes), ", ")
	method := normalizeMethod(e.Method)
	template := reviewScrubTemplate(e.Template)
	hits := reviewClampHits(e.Hits)
	statuses := reviewCleanStatuses(e.Statuses)
	switch e.Verdict {
	case VerdictDangerousSchemeDownload:
		return fmt.Sprintf("%s %s carries a download link with a dangerous href scheme (%s) — never a file download; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: link the real file over https",
			method, template, shapes, hits, ids, statuses)
	case VerdictDownloadDowngrade:
		return fmt.Sprintf("%s %s carries a download link that downgrades https to http (%s) — the file transfers in cleartext and can be swapped in transit; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: serve downloads over https",
			method, template, shapes, hits, ids, statuses)
	case VerdictAttachmentNoDisposition:
		return fmt.Sprintf("%s %s served an attachment-like content type (%s) with no Content-Disposition — the browser sniffs and decides inline-vs-save itself; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: send Content-Disposition: attachment with a safe filename",
			method, template, shapes, hits, ids, statuses)
	case VerdictCrossOriginDownload:
		return fmt.Sprintf("%s %s carries a download attribute on a cross-origin href (%s) — browsers ignore it and navigate instead of downloading; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	case VerdictDispositionPresent:
		return fmt.Sprintf("%s %s served a response with Content-Disposition present (%s) — presence only is recorded, attachment-vs-inline cannot be told from the recording; %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	case VerdictSameOriginDownload:
		return fmt.Sprintf("%s %s carries a same-origin download link (%s); %d hit(s), identities %s, statuses %v",
			method, template, shapes, hits, ids, statuses)
	default:
		return fmt.Sprintf("%s %s carries a download shape (%s); %d hit(s), identities %s, statuses %v — verdict not recognised, cannot be judged from the recording alone",
			method, template, shapes, hits, ids, statuses)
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
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, reviewOriginKey(ex.URL), template, verdict}, "\x00")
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
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
		g.statuses[ex.Status] = true
		if shape != "" {
			g.shapes[shape] = true
		}
	}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		page, err := parsePage(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)

		// Response side: judgeable only when headers
		// were captured (nil = not captured).
		if ex.ResponseHeaders != nil {
			// Duplicate Content-Type records are judged
			// each, as in the sibling guards (wave 9,
			// 2026-12-30): which duplicate a stack reads
			// is stack-dependent, so a clean first must
			// not hide an attachment-like second.
			// Distinct categories only; identical
			// duplicates count once.
			var categories []string
			seenCategory := map[string]bool{}
			for _, ct := range models.HeaderValues(ex.ResponseHeaders, "content-type") {
				if category := attachmentLikeTypes[mediaTypeOf(ct)]; category != "" &&
					!seenCategory[category] {
					seenCategory[category] = true
					categories = append(categories, category)
				}
			}
			if models.HasHeader(ex.ResponseHeaders, "content-disposition") {
				shape := "disposition:present"
				if len(categories) > 0 {
					shape += "+" + categories[0]
				}
				add(ex, template, VerdictDispositionPresent, false, shape)
			} else {
				for _, category := range categories {
					add(ex, template, VerdictAttachmentNoDisposition, true,
						"content-type:"+category)
				}
			}
		}

		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !strings.Contains(strings.ToLower(body), "download") {
			continue
		}
		tags := scanTags(body)
		// Review 2026-12-28b: the first <base href>
		// re-targets relative links; origin is still
		// judged against the page, resolution against
		// the base. Inert bases (template/comment
		// content) never reach scanTags output.
		base := page
		for _, tag := range tags {
			if tag.name != "base" {
				continue
			}
			href, ok := tag.attrs["href"]
			if !ok {
				continue
			}
			if resolved, err := resolveRef(page, href); err == nil &&
				resolved.Host != "" &&
				(strings.EqualFold(resolved.Scheme, "http") ||
					strings.EqualFold(resolved.Scheme, "https")) {
				base = resolved
			}
			break // first base with an href wins
		}
		for _, tag := range expandSrcdocTags(tags, 0) {
			if tag.name == "script" {
				for _, href := range scriptAnchorHrefs(tag.content) {
					verdict, loud, shape := classifyLinkBase(page, base, href)
					if verdict != "" {
						add(ex, template, verdict, loud, shape)
					}
				}
				continue
			}
			if tag.name != "a" && tag.name != "area" {
				continue
			}
			attrs := tag.attrs
			if _, ok := attrs["download"]; !ok {
				continue
			}
			href, ok := attrs["href"]
			if !ok || strings.TrimSpace(href) == "" {
				continue
			}
			verdict, loud, shape := classifyLinkBase(page, base, href)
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
	return classifyLinkBase(page, page, href)
}

// classifyLinkBase resolves href against base (the
// document base URL) but judges origin/downgrade
// against page.
func classifyLinkBase(page, base *url.URL, href string) (verdict string, loud bool, shape string) {
	ref, err := parsePage(normalizeRef(href))
	if err != nil {
		return "", false, ""
	}
	// Review 2026-12-28: a blob: href carries its
	// origin inside the URL (blob:https://host/id);
	// judge that origin. An opaque blob:null stays
	// unjudgeable.
	if strings.EqualFold(ref.Scheme, "blob") {
		inner, err := parsePage(normalizeRef(ref.Opaque))
		if err != nil || inner.Host == "" ||
			(!strings.EqualFold(inner.Scheme, "http") &&
				!strings.EqualFold(inner.Scheme, "https")) {
			return "", false, ""
		}
		if sameOriginURL(page, inner) {
			return VerdictSameOriginDownload, false, "href:same-origin"
		}
		return VerdictCrossOriginDownload, false, "href:cross-origin"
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
	resolved, err := resolveRef(base, href)
	if err != nil {
		return "", false, ""
	}
	sameOrigin := sameOriginURL(page, resolved)
	switch {
	case strings.EqualFold(page.Scheme, "https") &&
		strings.EqualFold(resolved.Scheme, "http") &&
		!isLoopbackHost(resolved.Hostname()):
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

// normalizeRef applies the URL cleanups browsers perform
// before parsing: tab/LF/CR removed everywhere, leading
// and trailing C0 controls/space trimmed, and backslashes
// read as slashes in special-scheme and protocol-relative
// references (https:\\host, \\host).
func normalizeRef(ref string) string {
	ref = wsStripReplacer.Replace(ref)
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
		canonicalHost(a.Hostname()) == canonicalHost(b.Hostname()) &&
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
	u, err := parsePage(raw)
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
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else if folded, ok := reviewSegment(seg); ok {
			parts = append(parts, folded)
		} else {
			parts = append(parts, models.FoldPathSegment(folded))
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
