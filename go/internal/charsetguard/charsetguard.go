// Package charsetguard inventories character-encoding
// declarations on HTML responses in recorded traffic:
// the Content-Type charset parameter and <meta charset>
// / http-equiv declarations.
//
// Why it matters: with no declared charset the browser
// sniffs the encoding, and sniffing can be steered —
// the classic case is UTF-7, where +ADw-script+AD4-
// decodes to markup in a page the server thought was
// inert text. A meta declaration that starts after the
// first 1024 bytes is outside the HTML prescan window
// and is ignored, which is the same as having none. A
// header/meta conflict leaves the winner to browser
// precedence rules. UTF-8 declared early (header or
// meta within the prescan window) is the good shape.
//
// Content-Type is on the recorder's value allowlist, so
// its charset parameter is judged when headers were
// captured. Limitation, stated plainly: when headers
// were not captured (ResponseHeaders nil), only the
// meta declaration can be seen, so a missing meta is
// reported as missing with shape "meta:absent+header:
// not-captured" — the header may still have declared
// it. Only charset categories are recorded; a known
// non-UTF-8 name is named from a fixed list, anything
// else is "other" so planted header text never lands
// in a report.
//
// Verdicts:
//   - charsetguard_dangerous_charset (loud): UTF-7
//     family or x-user-defined declared in header or
//     meta — encoding-sniffing XSS shape.
//   - charsetguard_charset_conflict (quiet): header and
//     meta declare different charsets.
//   - charsetguard_non_utf8_charset (quiet): a legacy
//     charset (windows-1252, shift_jis, …) declared.
//   - charsetguard_late_charset (quiet): meta charset
//     starts after byte 1024 and no header charset
//     covers it — outside the prescan window.
//   - charsetguard_missing_charset (quiet): HTML with
//     no charset declaration found.
//   - charsetguard_utf8_early (quiet): UTF-8 declared
//     in the header or in an early meta — good shape.
//
// Signals, not findings: a non-UTF-8 charset may be a
// deliberate legacy requirement.
package charsetguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictDangerousCharset = "charsetguard_dangerous_charset"
	VerdictCharsetConflict  = "charsetguard_charset_conflict"
	VerdictNonUTF8Charset   = "charsetguard_non_utf8_charset"
	VerdictLateCharset      = "charsetguard_late_charset"
	VerdictMissingCharset   = "charsetguard_missing_charset"
	VerdictUTF8Early        = "charsetguard_utf8_early"
)

// maxBodyScan bounds the HTML scanned per response.
const maxBodyScan = 256 * 1024

// prescanWindow is the HTML standard's byte window in
// which a meta charset declaration must start.
const prescanWindow = 1024

var (
	metaRe    = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	charsetRe = regexp.MustCompile(`(?is)(?:^|[\s/])charset\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	contentRe = regexp.MustCompile(`(?is)(?:^|[\s/])content\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	httpEquiv = regexp.MustCompile(`(?is)(?:^|[\s/])http-equiv\s*=\s*(?:"content-type"|'content-type'|content-type)`)
)

// Entry is one aggregated charsetguard signal. Shapes
// carries "source:category" only.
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
	case VerdictDangerousCharset:
		return fmt.Sprintf("%s %s declares a dangerous charset (%s) — UTF-7/x-user-defined decoding turns inert text into markup in sniffing browsers; %d hit(s), identities %s, statuses %v — signal only; fix if confirmed: declare charset=utf-8 in the Content-Type header",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictCharsetConflict:
		return fmt.Sprintf("%s %s declares conflicting charsets in header and meta (%s) — the winner is left to browser precedence; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictNonUTF8Charset:
		return fmt.Sprintf("%s %s declares a non-UTF-8 charset (%s) — legacy encoding surface; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictLateCharset:
		return fmt.Sprintf("%s %s declares its meta charset after the first %d bytes (%s) — outside the prescan window, so browsers ignore it; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, prescanWindow, shapes, e.Hits, ids, e.Statuses)
	case VerdictMissingCharset:
		return fmt.Sprintf("%s %s serves HTML with no charset declaration found (%s) — encoding is left to sniffing; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s declares UTF-8 early (%s); %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories charset declarations on HTML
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
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		if !isHTMLBody(body) {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		// A captured non-HTML content type means this is
		// not an HTML response to judge (contenttypeguard
		// owns the mismatch); a missing/unrecorded type
		// leaves the body shape as the evidence.
		headerCharset, headerKnown := "", false
		if ex.ResponseHeaders != nil {
			// Captured headers settle the header side,
			// unless the content-type value itself was
			// dropped at capture (present, valueless).
			headerKnown = !models.HasHeader(ex.ResponseHeaders, "content-type")
			if ct, ok := models.HeaderValue(ex.ResponseHeaders, "content-type"); ok {
				headerKnown = true
				if mt := mediaTypeOf(ct); mt != "text/html" &&
					mt != "application/xhtml+xml" {
					continue
				}
				headerCharset, headerKnown = charsetParam(ct), true
			}
		}
		template := templateOf(ex.URL)
		metaCharset, metaAt := metaCharsetOf(body)

		headerCat := charsetCategory(headerCharset)
		metaCat := charsetCategory(metaCharset)

		switch {
		case headerCat == "dangerous" || metaCat == "dangerous":
			source := "meta"
			if headerCat == "dangerous" {
				source = "header"
			}
			add(ex, template, VerdictDangerousCharset, true,
				source+":dangerous")
		case headerCharset != "" && metaCharset != "" &&
			normalizeCharset(headerCharset) != normalizeCharset(metaCharset):
			add(ex, template, VerdictCharsetConflict, false,
				"header:"+headerCat+"+meta:"+metaCat)
		case headerCharset != "":
			if headerCat == "utf-8" {
				add(ex, template, VerdictUTF8Early, false, "header:utf-8")
			} else {
				add(ex, template, VerdictNonUTF8Charset, false,
					"header:"+headerCat)
			}
		case metaCharset != "" && metaAt >= prescanWindow:
			add(ex, template, VerdictLateCharset, false,
				"meta:late-"+metaCat)
		case metaCharset != "":
			if metaCat == "utf-8" {
				add(ex, template, VerdictUTF8Early, false, "meta:utf-8")
			} else {
				add(ex, template, VerdictNonUTF8Charset, false,
					"meta:"+metaCat)
			}
		default:
			shape := "none:missing"
			if !headerKnown {
				shape = "meta:absent+header:not-captured"
			}
			add(ex, template, VerdictMissingCharset, false, shape)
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

func isHTMLBody(body string) bool {
	head := body
	if len(head) > 2048 {
		head = head[:2048]
	}
	lower := strings.ToLower(head)
	return strings.Contains(lower, "<html") ||
		strings.Contains(lower, "<!doctype html") ||
		strings.Contains(lower, "<head")
}

func mediaTypeOf(contentType string) string {
	mt, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(mt))
}

// charsetParam extracts the charset parameter value from
// a content type, or "".
func charsetParam(contentType string) string {
	_, params, _ := strings.Cut(contentType, ";")
	for _, p := range strings.Split(params, ";") {
		name, value, ok := strings.Cut(p, "=")
		if ok && strings.EqualFold(strings.TrimSpace(name), "charset") {
			return strings.Trim(strings.TrimSpace(value), `"`)
		}
	}
	return ""
}

// metaCharsetOf returns the first meta-declared charset
// and the byte offset its tag starts at, or ("", -1).
func metaCharsetOf(body string) (string, int) {
	for _, loc := range metaRe.FindAllStringIndex(body, -1) {
		tag := body[loc[0]:loc[1]]
		if m := charsetRe.FindStringSubmatch(tag); m != nil {
			for _, v := range m[1:] {
				if v != "" {
					return v, loc[0]
				}
			}
		}
		if httpEquiv.MatchString(tag) {
			if m := contentRe.FindStringSubmatch(tag); m != nil {
				for _, v := range m[1:] {
					if cs := charsetParam(v); cs != "" {
						return cs, loc[0]
					}
				}
			}
		}
	}
	return "", -1
}

func normalizeCharset(cs string) string {
	cs = strings.ToLower(strings.TrimSpace(cs))
	cs = strings.Trim(cs, `"`)
	switch cs {
	case "utf8", "unicode-1-1-utf-8":
		return "utf-8"
	case "latin1", "iso8859-1", "iso88591":
		return "iso-8859-1"
	}
	return cs
}

// knownNonUTF8 names legacy charsets that may be
// recorded verbatim; anything else is "other".
var knownNonUTF8 = map[string]bool{
	"iso-8859-1": true, "iso-8859-2": true, "iso-8859-15": true,
	"windows-1250": true, "windows-1251": true, "windows-1252": true,
	"windows-1256": true, "shift_jis": true, "euc-jp": true,
	"iso-2022-jp": true, "euc-kr": true, "gb2312": true, "gbk": true,
	"big5": true, "koi8-r": true, "utf-16": true, "utf-16le": true,
	"utf-16be": true, "us-ascii": true, "ascii": true,
}

// charsetCategory buckets a declared charset: "",
// "utf-8", "dangerous", a known legacy name, or "other".
func charsetCategory(cs string) string {
	n := normalizeCharset(cs)
	switch {
	case n == "":
		return ""
	case n == "utf-8":
		return "utf-8"
	case n == "utf-7" || n == "utf7" || strings.HasPrefix(n, "x-utf-7") ||
		n == "x-user-defined" || n == "csunicode11utf7":
		return "dangerous"
	case knownNonUTF8[n]:
		return n
	default:
		return "other"
	}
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
