// Package smuggleguard inventories HTTP request-smuggling
// framing markers in recorded headers: requests or
// responses whose body framing is ambiguous enough that
// two chained HTTP parsers (front-end proxy, back-end
// origin) could disagree about where one message ends
// and the next begins.
//
// Why it matters: when a front-end and a back-end
// disagree on framing — one honours Content-Length, the
// other Transfer-Encoding — an attacker can smuggle a
// second request inside the first, poisoning connection
// reuse for the next victim (CL.TE / TE.CL desync).
// Obfuscated Transfer-Encoding spellings
// (transfer_encoding, x-transfer-encoding,
// whitespace-padded names) are the classic probe: some
// parsers ignore them, others honour them, and that
// disagreement is exactly the desync primitive.
//
// Capture caveat: the recorder does not capture Host or
// Content-Length from the Go transport, so this module
// judges HAR/imported recordings and explicitly-set
// headers. Absence of a marker in a recording is NOT
// proof the wire was clean. Nil header capture is
// unjudgeable and produces nothing.
//
// Verdicts:
//   - smuggleguard_cl_te_both_served (loud): request
//     carries both Content-Length and Transfer-Encoding
//     and was served (2xx/3xx) instead of refused.
//   - smuggleguard_cl_te_both_refused (quiet): both
//     present but refused (>=400) — the good rejection.
//   - smuggleguard_te_obfuscated_name (loud): an
//     obfuscated Transfer-Encoding name variant was
//     present and the request was served (2xx/3xx).
//     The exact "te" header is legitimate and is not
//     counted.
//   - smuggleguard_response_cl_te (loud): response
//     carries both Content-Length and
//     Transfer-Encoding — response-splitting / cache
//     desync shape.
//   - smuggleguard_cl_obfuscated_name (loud): the
//     Content-Length mirror of the TE variant shape.
//   - smuggleguard_duplicate_framing_header (loud):
//     duplicate canonical CL/TE records served (CL.CL /
//     TE.TE shape). Response-side obfuscated/duplicate
//     framing is judged the same way.
//   - smuggleguard_chunked_request (quiet):
//     Transfer-Encoding only, served — inventoried.
//
// Header names only are recorded; no values. Signals,
// not findings: a single parser serving CL+TE may be
// perfectly consistent — desync needs a disagreeing
// chain, which only live differential testing proves.
package smuggleguard

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictCLTEBothServed   = "smuggleguard_cl_te_both_served"
	VerdictCLTEBothRefused  = "smuggleguard_cl_te_both_refused"
	VerdictTEObfuscatedName = "smuggleguard_te_obfuscated_name"
	VerdictResponseCLTE     = "smuggleguard_response_cl_te"
	VerdictChunkedRequest   = "smuggleguard_chunked_request"
	// Hardening 2026-12-16: mirror/duplicate framing shapes.
	VerdictCLObfuscatedName = "smuggleguard_cl_obfuscated_name"
	VerdictDuplicateFraming = "smuggleguard_duplicate_framing_header"
)

// Entry is one aggregated smuggleguard signal.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	// Headers holds obfuscated header-name variant labels
	// (names only, never values).
	Headers []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	// Rendered fields are inert even for a hand-built
	// Entry: Analyze normalises its inputs, and Detail
	// strips controls again so no field can inject a
	// line (or terminal escape) into a report.
	e.Method = stripControls(e.Method)
	e.Template = stripControls(e.Template)
	ids := stripControls(strings.Join(e.Identities, ", "))
	headers := stripControls(strings.Join(e.Headers, ", "))
	switch e.Verdict {
	case VerdictCLTEBothServed:
		return fmt.Sprintf("%s %s was served with both Content-Length and Transfer-Encoding on the request — ambiguous framing a chained parser pair could split differently (CL.TE/TE.CL desync shape); %d hit(s), identities %s, statuses %v — signal only: one consistent parser is safe, desync needs a disagreeing chain; fix: reject requests carrying both headers at the edge",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictTEObfuscatedName:
		return fmt.Sprintf("%s %s was served with an obfuscated Transfer-Encoding name (%s) — some parsers honour the variant, others ignore it, and that disagreement is the desync primitive; %d hit(s), identities %s, statuses %v — signal only: confirm what each hop in the chain does with the variant; fix: reject non-canonical Transfer-Encoding spellings at the edge",
			e.Method, e.Template, headers, e.Hits, ids, e.Statuses)
	case VerdictResponseCLTE:
		return fmt.Sprintf("%s %s responded with both Content-Length and Transfer-Encoding — ambiguous response framing (response-splitting / cache desync shape); %d hit(s), identities %s, statuses %v — signal only: confirm which header each hop honours; fix: emit exactly one framing header on responses",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictCLObfuscatedName:
		return fmt.Sprintf("%s %s was served with an obfuscated Content-Length name (%s) — some parsers honour the variant, others ignore it, and that disagreement is the desync primitive; %d hit(s), identities %s, statuses %v — signal only: confirm what each hop in the chain does with the variant; fix: reject non-canonical Content-Length spellings at the edge",
			e.Method, e.Template, headers, e.Hits, ids, e.Statuses)
	case VerdictDuplicateFraming:
		return fmt.Sprintf("%s %s carried duplicate framing headers (%s) and was served — hops that read different copies disagree on where the message ends (CL.CL/TE.TE desync shape); %d hit(s), identities %s, statuses %v — signal only: identical duplicates may be coalesced safely; fix: reject duplicate Content-Length/Transfer-Encoding at the edge",
			e.Method, e.Template, headers, e.Hits, ids, e.Statuses)
	case VerdictCLTEBothRefused:
		return fmt.Sprintf("%s %s carried both Content-Length and Transfer-Encoding and was refused — the good rejection; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s was served as a chunked (Transfer-Encoding only) request — inventoried; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories smuggling framing markers in
// recorded headers, loud first, then method, template
// and verdict. Nil header capture is unjudgeable and
// skipped; request and response sides are judged
// independently so one captured side still counts.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		headers    map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, header string) {
		method := normalizeMethod(ex.Method)
		key := strings.Join([]string{method, template, verdict}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				headers:    map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[label] = true
		}
		g.statuses[ex.Status] = true
		if header != "" {
			g.headers[header] = true
		}
	}

	for _, ex := range exchanges {
		template := templateOf(ex.URL)
		served := ex.Status >= 200 && ex.Status < 400
		refused := ex.Status >= 400

		if ex.RequestHeaders != nil {
			cl := canonicalHeader(ex.RequestHeaders, "content-length")
			te := canonicalHeader(ex.RequestHeaders, "transfer-encoding")
			switch {
			case cl && te && served:
				add(ex, template, VerdictCLTEBothServed, true, "")
			case cl && te && refused:
				add(ex, template, VerdictCLTEBothRefused, false, "")
			case te && !cl && served:
				add(ex, template, VerdictChunkedRequest, false, "")
			}
			if served {
				for _, variant := range obfuscatedTEVariants(ex.RequestHeaders) {
					add(ex, template, VerdictTEObfuscatedName, true, variant)
				}
				for _, variant := range obfuscatedCLVariants(ex.RequestHeaders) {
					add(ex, template, VerdictCLObfuscatedName, true, variant)
				}
				for _, dup := range duplicateFraming(ex.RequestHeaders) {
					add(ex, template, VerdictDuplicateFraming, true, dup)
				}
			}
		}

		if ex.ResponseHeaders != nil && ex.Status >= 200 {
			cl := canonicalHeader(ex.ResponseHeaders, "content-length")
			te := canonicalHeader(ex.ResponseHeaders, "transfer-encoding")
			obfTE := obfuscatedTEVariants(ex.ResponseHeaders)
			obfCL := obfuscatedCLVariants(ex.ResponseHeaders)
			// Canonical partner + obfuscated other half is the
			// same ambiguous response framing as CL+TE.
			if (cl && te) || (cl && len(obfTE) > 0) || (te && len(obfCL) > 0) {
				add(ex, template, VerdictResponseCLTE, true, "")
			}
			for _, variant := range obfTE {
				add(ex, template, VerdictTEObfuscatedName, true, variant)
			}
			for _, variant := range obfCL {
				add(ex, template, VerdictCLObfuscatedName, true, variant)
			}
			for _, dup := range duplicateFraming(ex.ResponseHeaders) {
				add(ex, template, VerdictDuplicateFraming, true, dup)
			}
		}
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Headers = sortedKeys(g.headers)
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

// canonicalHeader reports a present header whose name is
// exactly the canonical spelling (ASCII case aside).
// Deliberately not models.HasHeader: that lookup trims
// whitespace-padded names (wave-17 inventory semantics),
// but here padding is the obfuscation being judged — a
// padded " transfer-encoding" is the loud
// obfuscated-name shape, not also a canonical chunked
// request, and a padded Content-Length beside a
// canonical Transfer-Encoding is the obfuscated-CL
// shape, not canonical CL+TE. Counting padded names as
// canonical double-reported one wire shape under two
// verdicts (the TestCoverageObfuscatedAggregation
// drift: an extra quiet chunked entry). Exact matching
// also matches duplicateFraming, which never trimmed.
func canonicalHeader(headers []models.HeaderRecord, name string) bool {
	for _, h := range headers {
		if h.Present && asciiEqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

// asciiEqualFold is exact-length ASCII case folding:
// unicode fold lookalikes are not the canonical name.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// obfuscatedTEVariants returns the distinct obfuscated
// Transfer-Encoding name variants present, as labels.
// The canonical name and the legitimate "te" header are
// not variants.
func obfuscatedTEVariants(headers []models.HeaderRecord) []string {
	return obfuscatedVariants(headers, "transfer-encoding")
}

// obfuscatedCLVariants is the Content-Length mirror.
func obfuscatedCLVariants(headers []models.HeaderRecord) []string {
	return obfuscatedVariants(headers, "content-length")
}

// obfuscatedVariants recognises the spellings chained
// parsers disagree on: underscore, x- prefix, internal
// space, trailing colon (double-colon wire shape), and
// whitespace/control padding (hardening 2026-12-16
// widened the original three-shape list). Wave 50:
// stacking two tricks does not slip past — padding
// around a variant, DEL/format/unicode-space padding,
// whitespace where the hyphen belongs, a colon-glued
// value recorded inside the name, and obs-fold lines
// are the same shape. Every recognised name is an
// invalid header name or a known variant spelling, so
// valid distinct names (transfer.encoding,
// x-transfer-encoding-foo, unicode homoglyphs) stay
// quiet. Labels are fixed strings; the raw recorded
// name never reaches output.
func obfuscatedVariants(headers []models.HeaderRecord, canonical string) []string {
	seen := map[string]bool{}
	for _, h := range headers {
		if !h.Present {
			continue
		}
		name := strings.ToLower(h.Name)
		// Judge the whole name plus, for an obs-fold
		// shape, each folded line on its own: a parser
		// that unfolds (or splits) sees the tail line
		// as its own header.
		candidates := []string{name}
		folded := strings.ContainsAny(name, "\r\n")
		if folded {
			candidates = append(candidates,
				strings.FieldsFunc(name, func(r rune) bool {
					return r == '\r' || r == '\n'
				})...)
		}
		for _, candidate := range candidates {
			if label, ok := variantLabel(candidate, canonical, folded); ok {
				seen[label] = true
			}
		}
	}
	return sortedKeys(seen)
}

// variantLabel maps one recorded name to its fixed
// variant label, if it is an obfuscated spelling of
// canonical. folded marks a line lifted out of an
// obs-fold shape, where even the exact canonical
// spelling is obfuscated by its placement.
func variantLabel(name, canonical string, folded bool) (string, bool) {
	underscore := strings.Replace(canonical, "-", "_", 1)
	spaced := strings.Replace(canonical, "-", " ", 1)
	trimmed := trimNamePadding(name)

	// A colon inside the recorded name is the
	// double-colon wire shape, with or without the
	// value glued on ("transfer-encoding:chunked").
	// No valid header name contains a colon.
	if i := strings.Index(trimmed, ":"); i >= 0 {
		head := trimNamePadding(trimmed[:i])
		switch head {
		case canonical, underscore, spaced, "x-" + canonical:
			return head + ":", true
		}
		if normalizeInternalPadding(head) == canonical {
			return canonical + ":", true
		}
		return "", false
	}

	switch trimmed {
	case underscore:
		return underscore, true
	case "x-" + canonical:
		return "x-" + canonical, true
	case spaced:
		return spaced, true
	case canonical:
		if folded || trimmed != name {
			return canonical + " (whitespace-padded name)", true
		}
		return "", false
	}

	// Whitespace/control where the hyphen belongs, or
	// padding around it ("transfer\tencoding",
	// "transfer - encoding"): still an invalid name
	// that only differs from canonical by padding.
	switch normalizeInternalPadding(trimmed) {
	case canonical:
		return canonical + " (whitespace-obfuscated name)", true
	case "x-" + canonical:
		return "x-" + canonical, true
	}
	return "", false
}

// normalizeInternalPadding folds padding runs inside a
// name to the hyphen they replace, dropping padding
// that merely surrounds a real hyphen. Existing
// hyphens are never collapsed, so the pinned
// near-miss "transfer--encoding" stays quiet.
func normalizeInternalPadding(name string) string {
	runes := []rune(name)
	var b strings.Builder
	for i := 0; i < len(runes); {
		if !isNamePadding(runes[i]) {
			b.WriteRune(runes[i])
			i++
			continue
		}
		j := i
		for j < len(runes) && isNamePadding(runes[j]) {
			j++
		}
		prevHyphen := i > 0 && runes[i-1] == '-'
		nextHyphen := j < len(runes) && runes[j] == '-'
		if i > 0 && j < len(runes) && !prevHyphen && !nextHyphen {
			b.WriteByte('-')
		}
		i = j
	}
	return b.String()
}

// isNamePadding reports the characters parsers variously
// trim or choke on around a header name: C0 controls,
// space, DEL, unicode spaces and format characters
// (zero-width space, BOM, bidi controls, soft hyphen).
func isNamePadding(r rune) bool {
	return r <= ' ' || r == '\u007f' || unicode.IsSpace(r) ||
		unicode.Is(unicode.Cf, r)
}

// trimNamePadding strips name padding from both ends.
func trimNamePadding(name string) string {
	return strings.TrimFunc(name, isNamePadding)
}

// duplicateFraming returns labels for canonical framing
// headers recorded more than once. Matching is exact
// ASCII case-folding, like canonicalHeader: a padded
// second copy is the obfuscated-name shape, not also a
// duplicate.
func duplicateFraming(headers []models.HeaderRecord) []string {
	counts := map[string]int{}
	for _, h := range headers {
		if !h.Present {
			continue
		}
		for _, name := range []string{"content-length", "transfer-encoding"} {
			if asciiEqualFold(h.Name, name) {
				counts[name]++
			}
		}
	}
	seen := map[string]bool{}
	for name, n := range counts {
		if n > 1 {
			seen[name+" (duplicate)"] = true
		}
	}
	return sortedKeys(seen)
}

// normalizeMethod folds a recorded method so padded or
// control-split spellings of one method aggregate
// together and cannot inject into Detail.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) ||
			unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// normalizeLabel folds an identity label so padded
// spellings of one identity aggregate together and a
// label cannot inject lines into Detail: controls and
// format characters drop, unicode spaces fold to one
// ASCII space. An all-padding label normalises to ""
// and lists no identity.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// stripControls removes control and format characters
// (newlines, terminal escapes, zero-width/bidi marks)
// from a rendered field.
func stripControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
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
		// Percent-encoded controls (%0a, %1b) decode into
		// the path: strip them so a segment cannot inject
		// Detail lines, and trim padding so padded
		// spellings of one route aggregate together.
		seg = strings.TrimSpace(stripControls(seg))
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
