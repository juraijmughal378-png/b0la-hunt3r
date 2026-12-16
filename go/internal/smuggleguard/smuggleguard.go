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
	ids := strings.Join(e.Identities, ", ")
	switch e.Verdict {
	case VerdictCLTEBothServed:
		return fmt.Sprintf("%s %s was served with both Content-Length and Transfer-Encoding on the request — ambiguous framing a chained parser pair could split differently (CL.TE/TE.CL desync shape); %d hit(s), identities %s, statuses %v — signal only: one consistent parser is safe, desync needs a disagreeing chain; fix: reject requests carrying both headers at the edge",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictTEObfuscatedName:
		return fmt.Sprintf("%s %s was served with an obfuscated Transfer-Encoding name (%s) — some parsers honour the variant, others ignore it, and that disagreement is the desync primitive; %d hit(s), identities %s, statuses %v — signal only: confirm what each hop in the chain does with the variant; fix: reject non-canonical Transfer-Encoding spellings at the edge",
			e.Method, e.Template, strings.Join(e.Headers, ", "), e.Hits, ids, e.Statuses)
	case VerdictResponseCLTE:
		return fmt.Sprintf("%s %s responded with both Content-Length and Transfer-Encoding — ambiguous response framing (response-splitting / cache desync shape); %d hit(s), identities %s, statuses %v — signal only: confirm which header each hop honours; fix: emit exactly one framing header on responses",
			e.Method, e.Template, e.Hits, ids, e.Statuses)
	case VerdictCLObfuscatedName:
		return fmt.Sprintf("%s %s was served with an obfuscated Content-Length name (%s) — some parsers honour the variant, others ignore it, and that disagreement is the desync primitive; %d hit(s), identities %s, statuses %v — signal only: confirm what each hop in the chain does with the variant; fix: reject non-canonical Content-Length spellings at the edge",
			e.Method, e.Template, strings.Join(e.Headers, ", "), e.Hits, ids, e.Statuses)
	case VerdictDuplicateFraming:
		return fmt.Sprintf("%s %s carried duplicate framing headers (%s) and was served — hops that read different copies disagree on where the message ends (CL.CL/TE.TE desync shape); %d hit(s), identities %s, statuses %v — signal only: identical duplicates may be coalesced safely; fix: reject duplicate Content-Length/Transfer-Encoding at the edge",
			e.Method, e.Template, strings.Join(e.Headers, ", "), e.Hits, ids, e.Statuses)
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
		method := strings.ToUpper(strings.TrimSpace(ex.Method))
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
		g.identities[ex.IdentityLabel] = true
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
// widened the original three-shape list).
func obfuscatedVariants(headers []models.HeaderRecord, canonical string) []string {
	seen := map[string]bool{}
	underscore := strings.Replace(canonical, "-", "_", 1)
	spaced := strings.Replace(canonical, "-", " ", 1)
	for _, h := range headers {
		if !h.Present {
			continue
		}
		name := strings.ToLower(h.Name)
		switch {
		case name == underscore:
			seen[underscore] = true
		case name == "x-"+canonical:
			seen["x-"+canonical] = true
		case name == spaced:
			seen[spaced] = true
		case name == canonical+":":
			seen[canonical+":"] = true
		case name != canonical && trimNamePadding(name) == canonical:
			seen[canonical+" (whitespace-padded name)"] = true
		}
	}
	return sortedKeys(seen)
}

// trimNamePadding strips ASCII whitespace, C0 controls
// and unicode spaces from both ends of a header name.
func trimNamePadding(name string) string {
	return strings.TrimFunc(name, func(r rune) bool {
		return r <= ' ' || r == '\u00a0' || r == '\u2003' || r == '\u202f'
	})
}

// duplicateFraming returns labels for canonical framing
// headers recorded more than once.
func duplicateFraming(headers []models.HeaderRecord) []string {
	counts := map[string]int{}
	for _, h := range headers {
		if !h.Present {
			continue
		}
		name := strings.ToLower(h.Name)
		if name == "content-length" || name == "transfer-encoding" {
			counts[name]++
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
