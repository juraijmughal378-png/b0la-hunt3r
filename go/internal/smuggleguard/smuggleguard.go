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
//     (canonical or obfuscated spelling of either) and
//     was served (2xx/3xx) instead of refused.
//   - smuggleguard_cl_te_both_refused (quiet): both
//     present but refused (>=400) — the good rejection.
//   - smuggleguard_te_obfuscated_name (loud): an
//     obfuscated Transfer-Encoding name variant was
//     present and the request was served (2xx/3xx).
//     The exact "te" header is legitimate and is not
//     counted.
//   - smuggleguard_response_cl_te (loud): response
//     carries both Content-Length and
//     Transfer-Encoding (canonical or obfuscated
//     spelling of either) — response-splitting / cache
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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

const (
	VerdictCLTEBothServed   = "smuggleguard_cl_te_both_served"
	VerdictCLTEBothRefused  = "smuggleguard_cl_te_both_refused"
	VerdictTEObfuscatedName = "smuggleguard_te_obfuscated_name"
	VerdictResponseCLTE     = "smuggleguard_response_cl_te"
	VerdictChunkedRequest   = "smuggleguard_chunked_request"
	// Hardening 2026-12-16: mirror/duplicate framing shapes.
	VerdictCLObfuscatedName = "smuggleguard_cl_obfuscated_name"
	VerdictDuplicateFraming = "smuggleguard_duplicate_framing_header"
	// H2C upgrade (2026-12-29 lane K): an Upgrade request
	// carrying HTTP2-Settings is the h2c-smuggling shape —
	// a front-end that forwards the upgrade while the
	// back-end speaks HTTP/2 on the same connection lets
	// smuggled streams ride the victim's connection.
	VerdictH2CUpgrade = "smuggleguard_h2c_upgrade"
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
	// line (or terminal escape) into a report. Lists are
	// deduped and bounded (wave5A, sessionfix precedent)
	// so a hand-built entry cannot bloat a report.
	e.Method = displayMethod(normalizeMethod(e.Method))
	e.Template = scrubTemplate(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	displayIDs := []string{}
	seenID := map[string]bool{}
	for _, id := range e.Identities {
		label := id
		if !isGeneratedRedactedLabel(id) {
			label = displayLabel(normalizeLabel(id))
		}
		if label == "" || seenID[label] {
			continue
		}
		seenID[label] = true
		displayIDs = append(displayIDs, label)
		if len(displayIDs) >= 32 {
			break
		}
	}
	ids := strings.Join(displayIDs, ", ")
	displayHeaders := []string{}
	seenHeader := map[string]bool{}
	for _, h := range e.Headers {
		label := scrubHeaderLabel(h)
		if seenHeader[label] {
			continue
		}
		seenHeader[label] = true
		displayHeaders = append(displayHeaders, label)
		if len(displayHeaders) >= 32 {
			break
		}
	}
	headers := strings.Join(displayHeaders, ", ")
	statuses := []int{}
	seenStatus := map[int]bool{}
	for _, st := range e.Statuses {
		if st < 100 || st > 599 || seenStatus[st] {
			continue
		}
		seenStatus[st] = true
		statuses = append(statuses, st)
		if len(statuses) >= 32 {
			break
		}
	}
	e.Statuses = statuses
	// A quiet obfuscated/duplicate entry whose statuses
	// are all refusals (hand-built; Analyze drops refused
	// obfuscated shapes) must not claim it was served.
	refusedOnly := !e.Loud && len(e.Statuses) > 0
	for _, st := range e.Statuses {
		if st < 400 {
			refusedOnly = false
		}
	}
	if refusedOnly {
		switch e.Verdict {
		case VerdictTEObfuscatedName, VerdictCLObfuscatedName,
			VerdictDuplicateFraming:
			return fmt.Sprintf("%s %s carried an obfuscated or duplicate framing header (%s) and was refused — the good rejection; %d hit(s), identities %s, statuses %v",
				e.Method, e.Template, headers, e.Hits, ids, e.Statuses)
		}
	}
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
	case VerdictChunkedRequest:
		return fmt.Sprintf("%s %s was served as a chunked (Transfer-Encoding only) request — inventoried; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictH2CUpgrade:
		return fmt.Sprintf("%s %s was served carrying an h2c upgrade shape (Upgrade with HTTP2-Settings) — a front-end that forwards the upgrade while the back-end speaks HTTP/2 on the reused connection is the h2c-smuggling primitive; %d hit(s), identities %s, statuses %v — signal only: a deliberate h2c deployment looks the same; fix: strip Upgrade/HTTP2-Settings at the edge unless h2c is intended end to end",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s inventoried — unjudged verdict, no claim made; %d hit(s), identities %s, statuses %v",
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
		origin     string
		identities map[string]bool
		statuses   map[int]bool
		headers    map[string]bool
	}
	groups := map[string]*agg{}
	add := func(ex models.Exchange, template, verdict string, loud bool, header string) {
		method := displayMethod(normalizeMethod(ex.Method))
		// Origin scopes grouping (never rendered): the
		// same path on two hosts is different framing
		// evidence and must not merge hits/identities.
		origin := canonicalOrigin(ex.URL)
		key := strings.Join([]string{origin, method, template, verdict, fmt.Sprint(loud)}, "\x00")
		g, ok := groups[key]
		if !ok {
			g = &agg{
				entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
				origin:     origin,
				identities: map[string]bool{},
				statuses:   map[int]bool{},
				headers:    map[string]bool{},
			}
			groups[key] = g
		}
		g.entry.Hits++
		if label := normalizeLabel(ex.IdentityLabel); label != "" {
			g.identities[displayLabel(label)] = true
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
			obfTE := obfuscatedTEVariants(ex.RequestHeaders)
			obfCL := obfuscatedCLVariants(ex.RequestHeaders)
			// Canonical partner + obfuscated other half
			// (or obfuscated + obfuscated) is the same
			// ambiguous framing as canonical CL+TE: a
			// chained parser that honours the variant
			// splits the message where one that ignores
			// it does not. The response side already
			// judged it this way; the request side
			// silently missed it (2026-12-19).
			clAny := cl || len(obfCL) > 0
			teAny := te || len(obfTE) > 0
			switch {
			case clAny && teAny && served:
				add(ex, template, VerdictCLTEBothServed, true, "")
			case clAny && teAny && refused:
				add(ex, template, VerdictCLTEBothRefused, false, "")
			case te && !clAny && served:
				add(ex, template, VerdictChunkedRequest, false, "")
			}
			if served && canonicalHeader(ex.RequestHeaders, "upgrade") &&
				canonicalHeader(ex.RequestHeaders, "http2-settings") {
				add(ex, template, VerdictH2CUpgrade, true, "http2-settings")
			}
			if served {
				for _, variant := range obfTE {
					add(ex, template, VerdictTEObfuscatedName, true, variant)
				}
				for _, variant := range obfCL {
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
			// Canonical partner + obfuscated other half
			// (or obfuscated + obfuscated) is the same
			// ambiguous response framing as CL+TE.
			if (cl || len(obfCL) > 0) && (te || len(obfTE) > 0) {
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

	type row struct {
		entry  Entry
		origin string
	}
	rows := []row{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Headers = sortedKeys(g.headers)
		rows = append(rows, row{g.entry, g.origin})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].entry, rows[j].entry
		if a.Loud != b.Loud {
			return a.Loud
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict
		}
		return rows[i].origin < rows[j].origin
	})
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.entry)
	}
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

	// A percent-encoded dash (transfer%2dencoding) is
	// read as the framing header by a layer that
	// percent-decodes header names (2026-12-29 lane AX
	// third pass).
	if strings.Contains(trimmed, "%") {
		if decoded, err := url.PathUnescape(trimmed); err == nil &&
			decoded != trimmed {
			if decoded == canonical {
				return canonical + " (percent-encoded name)", true
			}
			if label, ok := variantLabel(decoded, canonical, folded); ok {
				return label + " (percent-encoded name)", true
			}
		}
	}

	// A colon inside the recorded name is the
	// double-colon wire shape, with or without the
	// value glued on ("transfer-encoding:chunked").
	// No valid header name contains a colon.
	if i := strings.Index(trimmed, ":"); i >= 0 {
		head := trimNamePadding(trimmed[:i])
		switch head {
		case canonical, underscore, spaced, "x-" + canonical,
			"x_" + underscore, "x_" + canonical, "x-" + underscore:
			return head + ":", true
		}
		normalised := strings.ReplaceAll(
			normalizeInternalPadding(head), "_", "-")
		if normalised == canonical || normalised == "x-"+canonical {
			return canonical + ":", true
		}
		return "", false
	}

	switch trimmed {
	case underscore:
		return underscore, true
	case "x-" + canonical:
		return "x-" + canonical, true
	// Stacking the x- prefix with the underscore spelling
	// is the same variant shape (2026-12-19).
	case "x_" + underscore, "x_" + canonical, "x-" + underscore:
		return trimmed, true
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
	normalised := strings.ReplaceAll(
		normalizeInternalPadding(trimmed), "_", "-")
	switch normalised {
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

// foldLookalike folds fullwidth ASCII and Cyrillic/Greek
// letters that render as Latin ones to the Latin letter
// they imitate, so a lookalike spelling of a method,
// identity or route word cannot split aggregation
// (2026-12-19 hardening, shadow precedent). Header
// names are deliberately not folded: a homoglyph header
// name is a valid distinct name no parser folds.
func foldLookalike(r rune) rune {
	if folded := reviewFoldRune(r); folded != r {
		return folded
	}
	if r >= '！' && r <= '～' {
		return r - 0xFEE0
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	return r
}

var lookalikes = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
	'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'Х': 'X', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p',
	'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k', 'і': 'i',
	'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P',
	'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z', 'α': 'a', 'ε': 'e',
	'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x', 'ω': 'w',
}

func isFormatRune(r rune) bool {
	return unicode.Is(unicode.Cf, r) || r == '\u034f' ||
		(r >= '\ufe00' && r <= '\ufe0f') ||
		(r >= '\U000e0100' && r <= '\U000e01ef')
}

// normalizeMethod folds a recorded method so padded,
// control-split or lookalike spellings of one method
// aggregate together and cannot inject into Detail.
func normalizeMethod(method string) string {
	var b strings.Builder
	for _, r := range method {
		if r == utf8.RuneError || unicode.IsSpace(r) ||
			unicode.IsControl(r) || isFormatRune(r) {
			continue
		}
		b.WriteRune(foldLookalike(r))
	}
	return strings.ToUpper(b.String())
}

// normalizeLabel canonicalises an identity label for
// aggregation: lookalikes fold, format/bidi characters
// drop, whitespace collapses and case folds, so
// "Alice", fullwidth and bidi-split spellings are one
// identity and no label can inject report lines. An
// all-padding label normalises to "" and lists no
// identity.
func normalizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if isFormatRune(r) || r == utf8.RuneError {
			return -1
		}
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ' '
		}
		return foldLookalike(r)
	}, label)
	return strings.ToLower(strings.Join(strings.Fields(cleaned), " "))
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled.
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
	"xoxp-", "xoxa-", "xoxr-", "xoxs-", "npm_", "pypi-",
	"whsec_", "hf_", "xoxe-", "password=", "token=", "secret=",
	"-----begin",
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string:
// a secret glued to a label or method is still the
// secret. Fields are judged token-shaped individually.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isAlnumByte(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// displayLabel renders an identity key for output: a
// secret/email/token-shaped label redacts with a hash
// suffix so distinct labels stay distinct records, and
// length is bounded. Aggregation uses the full key.
func displayLabel(key string) string {
	if key == "" {
		return ""
	}
	if strings.ContainsAny(key, "@,;") || containsSecretShape(key) ||
		models.IsTokenPathSegment(key) {
		return "{redacted}~" + shortHash(key)
	}
	if utf8.RuneCountInString(key) > 128 {
		return string([]rune(key)[:64]) + "…~" + shortHash(key)
	}
	return key
}

// displayMethod renders a normalised method for output:
// a secret-shaped, over-long or non-method-shaped value
// (a credential recorded as the method) redacts instead
// of printing. Real methods are short letter tokens.
func displayMethod(method string) string {
	if method == "" {
		return ""
	}
	if containsSecretShape(method) ||
		models.IsTokenPathSegment(method) ||
		utf8.RuneCountInString(method) > 16 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// scrubHeaderLabel renders a header-variant label for
// Detail: only the fixed labels Analyze generates pass;
// anything else (a hand-built entry carrying a secret)
// redacts.
func scrubHeaderLabel(label string) string {
	if label == "http2-settings" {
		return label
	}
	// Percent-encoded name variants append this suffix per
	// encoding layer (2026-12-29c); judge the base label
	// so the module's own fixed labels render instead of
	// redacting (lane AK 2026-12-30).
	base := label
	for strings.HasSuffix(base, " (percent-encoded name)") {
		base = strings.TrimSuffix(base, " (percent-encoded name)")
	}
	for _, canonical := range []string{
		"content-length", "transfer-encoding",
	} {
		underscore := strings.Replace(canonical, "-", "_", 1)
		spaced := strings.Replace(canonical, "-", " ", 1)
		known := []string{
			canonical, underscore, spaced, "x-" + canonical,
			"x_" + underscore, "x_" + canonical, "x-" + underscore,
			canonical + ":", underscore + ":", spaced + ":",
			"x-" + canonical + ":", "x_" + underscore + ":",
			"x_" + canonical + ":", "x-" + underscore + ":",
			canonical + " (whitespace-padded name)",
			canonical + " (whitespace-obfuscated name)",
			canonical + " (duplicate)",
		}
		for _, k := range known {
			if base == k {
				return label
			}
		}
	}
	return "{redacted}"
}

// isGeneratedRedactedLabel reports the exact label
// shape displayLabel generates ({redacted}~ + 8 hex
// digits). Anything else wearing the prefix is a
// hand-built value and is scrubbed like any identity
// (wave15).
func isGeneratedRedactedLabel(id string) bool {
	const prefix = "{redacted}~"
	if !strings.HasPrefix(id, prefix) ||
		len(id) != len(prefix)+8 {
		return false
	}
	for _, c := range id[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// browserURLSpelling rewrites a recorded URL the way a
// browser resolves it before Go parses it: leading/
// trailing C0-or-space padding trimmed, tab/newline
// characters stripped, backslashes are path separators
// in the head of a special-scheme or protocol-relative
// URL (https:\\host\\submit, //host\\submit — wave5A),
// and a percent-encoded host is decoded (wave15,
// captchaguard precedent). Without it one origin/route
// in a browser spelling split into a second entry
// templated "/".
func browserURLSpelling(raw string) string {
	raw = strings.Trim(raw, "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
	raw = wsStripReplacer.Replace(raw)
	if i := strings.Index(raw, ":"); i > 0 && isSchemeSpelling(raw[:i]) ||
		strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, "\\\\") {
		head, tail := raw, ""
		if j := strings.IndexAny(raw, "?#"); j >= 0 {
			head, tail = raw[:j], raw[j:]
		}
		raw = strings.ReplaceAll(head, "\\", "/") + tail
	}
	return decodePercentHost(raw)
}

func isSchemeSpelling(s string) bool {
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return s != ""
}

func decodePercentHost(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	end := len(rest)
	for j := 0; j < len(rest); j++ {
		if rest[j] == '/' || rest[j] == '?' || rest[j] == '#' {
			end = j
			break
		}
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	hostport := authority[at+1:]
	// Byte-wise rebuild: appending string(byte) would
	// re-encode each UTF-8 byte of a non-ASCII host as
	// its own rune, mangling ideographic-dot and IDN
	// spellings so they never group with the plain host
	// (2026-12-29 lane AF second pass).
	var decoded strings.Builder
	for j := 0; j < len(hostport); j++ {
		if hostport[j] == '%' && j+2 < len(hostport) {
			if n, err := strconv.ParseUint(hostport[j+1:j+3], 16, 8); err == nil &&
				(n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z' ||
					n >= '0' && n <= '9' || n == '-' || n == '.') {
				decoded.WriteByte(byte(n))
				j += 2
				continue
			}
		}
		decoded.WriteByte(hostport[j])
	}
	if decoded.String() == hostport {
		return raw
	}
	return raw[:i+3] + authority[:at+1] + decoded.String() + rest[end:]
}

// canonicalOrigin is the grouping origin of a recorded
// URL: scheme and host folded, trailing dots trimmed,
// ports compared numerically with defaults dropped, and
// loopback spellings unified. It is a grouping key only,
// never rendered.
func canonicalOrigin(rawURL string) string {
	rawURL = browserURLSpelling(strings.TrimSpace(rawURL))
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		// Malformed recordings group by their raw
		// authority spelling, hashed so no credential
		// in it is carried anywhere.
		if i := strings.Index(rawURL, "://"); i >= 0 {
			rest := rawURL[i+3:]
			if j := strings.IndexAny(rest, "/?#"); j >= 0 {
				rest = rest[:j]
			}
			return "raw~" + shortHash(strings.ToLower(rest))
		}
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	host = strings.Map(func(r rune) rune {
		if isFormatRune(r) {
			return -1
		}
		// UTS46 label separators: the ideographic full
		// stops name the same host as the ASCII dot
		// (2026-12-29 lane AF second pass).
		if r == 0x3002 || r == 0xff61 {
			return '.'
		}
		return foldLookalike(r)
	}, host)
	host = strings.TrimRight(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	} else if isLoopbackAton(host) {
		// inet_aton loopback spellings (127.1,
		// 2130706433, 0x7f000001, 0177.0.0.1) name the
		// same authority as localhost (wave5A,
		// sessionfix precedent). *.localhost stays a
		// distinct origin.
		host = "localhost"
	}
	port := parsed.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
			if scheme == "https" && n == 443 ||
				scheme == "http" && n == 80 {
				port = ""
			}
		}
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

// isLoopbackAton reports whether a hostname is an
// inet_aton spelling of a 127/8 address.
func isLoopbackAton(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, 0, len(parts))
	for _, part := range parts {
		v, ok := parseAtonPart(part)
		if !ok {
			return false
		}
		values = append(values, v)
	}
	if len(values) == 1 {
		return values[0]>>24 == 127 && values[0] <= 0xffffffff
	}
	return values[0] == 127
}

func parseAtonPart(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}
	base := 10
	digits := part
	switch {
	case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
		base, digits = 16, part[2:]
	case len(part) > 1 && part[0] == '0':
		base, digits = 8, part[1:]
	}
	v, err := strconv.ParseUint(digits, base, 64)
	return v, err == nil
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
	u, err := url.Parse(browserURLSpelling(raw))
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
		// the path: cleanSegment strips them so a
		// segment cannot inject Detail lines, folds
		// lookalike spellings of one route together,
		// bounds length, and folds secret/ID shapes.
		seg = strings.TrimSpace(stripControls(seg))
		if seg == "" {
			continue
		}
		parts = append(parts, cleanSegment(seg))
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

// cleanSegment renders one path segment safe:
// lookalikes fold, format/bidi characters drop, ID and
// secret shapes fold via the shared models rule, and
// length is bounded. Plain structure (password-reset,
// {userId}) survives.
func cleanSegment(seg string) string {
	seg = strings.Map(func(r rune) rune {
		if isFormatRune(r) || unicode.IsControl(r) ||
			r == utf8.RuneError {
			return -1
		}
		return foldLookalike(r)
	}, seg)
	seg = strings.TrimSpace(seg)
	if seg == "" {
		return "{redacted}"
	}
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	if isIDShaped(seg) {
		return "{id}"
	}
	if strings.Contains(seg, "@") || containsSecretShape(seg) {
		return "{redacted}"
	}
	if folded, ok := reviewIDSegment(seg); ok {
		return folded
	}
	return models.FoldPathSegment(seg)
}

// scrubTemplate applies the same segment cleaning to a
// hand-built template before Detail renders it.
func scrubTemplate(template string) string {
	segments := []string{}
	for _, seg := range strings.Split(template, "/") {
		if seg == "" {
			continue
		}
		segments = append(segments, cleanSegment(seg))
	}
	return "/" + strings.Join(segments, "/")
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
