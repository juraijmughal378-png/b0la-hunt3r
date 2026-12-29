// Package pathnorm is the path-normalisation /
// middleware-bypass surface inventory over recorded
// traffic.
//
// The bug class is a disagreement about what a path
// is. Authentication and authorisation middleware
// typically matches the path as spelled — a prefix
// rule, a route table, an allowlist — while the
// framework behind it routes a normalised form of
// that same path. When the two disagree, a spelling
// the middleware does not recognise as protected can
// reach the handler the middleware was guarding:
// //admin, /./admin, /api/../admin, /admin%2f..,
// backslashes where slashes were expected,
// ;jsessionid matrix parameters glued to a segment,
// a trailing slash the rule did not allow for,
// encoded dots (%2e%2e), or double encoding
// (%252f) that one layer decodes once and the next
// decodes again. None of these spellings is an attack
// by itself — proxies, clients and frameworks produce
// them innocently — but a recording in which a
// non-canonical spelling was served is a recording
// in which something downstream accepted a path the
// edge may never have judged.
//
// This module inventories that surface from the
// recordings alone, per (method, canonical
// template). The canonical form is computed here,
// from the raw path exactly as recorded (net/url
// would normalise some spellings away before they
// could be seen): percent-decoded repeatedly (up to
// three passes, so double encoding unwraps),
// backslashes read as slashes, repeated slashes
// collapsed, "." and ".." segments resolved,
// ;matrix parameters stripped per segment, and a
// trailing slash trimmed except at the root. Case
// is never folded: paths are case-sensitive, so
// /Admin and /admin keep distinct templates, and a
// differently-cased twin is recorded as its own
// shape instead. Shapes detected on the raw
// spelling: double_slash, dot_segment,
// dotdot_segment, encoded_slash (%2f),
// encoded_backslash (%5c), raw_backslash,
// encoded_dot (%2e), double_encoded (%25 followed
// by hex), matrix_param, and two twin-dependent
// shapes that only exist against a recorded
// counterpart — trailing_slash (the canonical twin
// without the slash was also recorded) and
// case_variant (a differently-cased twin was also
// recorded; the non-lowercase spelling carries the
// shape, the lowercase spelling being the canonical
// reference).
//
// Verdicts:
//   - pathnorm_variant_served_canonical_refused:
//     a variant spelling was served 2xx while the
//     canonical spelling of the same method and
//     template was refused 401/403 for the same
//     identity somewhere in the recordings. Loud:
//     this is the strongest recorded telltale of a
//     middleware bypass — the guard demonstrably
//     said no to one spelling and the handler
//     demonstrably said yes to another, for one
//     and the same account.
//   - pathnorm_variant_served: a variant spelling
//     was served 2xx with no same-identity
//     canonical refusal recorded. Loud when a
//     served shape is dotdot_segment,
//     encoded_slash or double_encoded — spellings
//     whose only plausible purpose is to be read
//     differently by two layers — and quiet for
//     the spellings innocent clients also produce
//     (double_slash, dot_segment, matrix_param,
//     trailing_slash, raw_backslash, encoded_dot,
//     encoded_backslash, case_variant).
//   - pathnorm_variant_refused: a variant spelling
//     was seen only refused (4xx), and no variant
//     of the template was served. Quiet: the edge
//     may be normalising or denying correctly, and
//     the entry exists so that behaviour is on the
//     record rather than invisible.
//
// Canonical-refused evidence and twin shapes are scoped
// to one authority host: a refusal on one host promotes
// nothing on another. Entries carry the canonical
// template (ID-shaped
// segments folded to {id}, token-shaped segments
// folded by models.FoldPathSegment) and shape names
// only — never the raw variant path, whose segments
// can carry session ids and tokens (a ;jsessionid
// value is exactly the kind of thing that must not
// land in a report). A verdict is a signal, never a
// finding: the framework may normalise before the
// auth check as well as after it, the variant may
// have been served a public page, and a canonical
// refusal may predate a policy change. Only a live
// probe against an owned test account, confirmed
// by the oracle, turns a spelling disagreement
// into a finding.
//
// Guardrails: pure and offline, recorded exchanges
// only, no network I/O, inputs never mutated, and
// no path is ever rewritten or replayed here.
package pathnorm

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// Verdicts emitted by Analyze.
const (
	VerdictVariantServedCanonicalRefused = "pathnorm_variant_served_canonical_refused"
	VerdictVariantServed                 = "pathnorm_variant_served"
	VerdictVariantRefused                = "pathnorm_variant_refused"
)

// Shapes detected on a raw recorded path spelling.
const (
	ShapeDoubleSlash       = "double_slash"
	ShapeDotSegment        = "dot_segment"
	ShapeDotDotSegment     = "dotdot_segment"
	ShapeEncodedSlash      = "encoded_slash"
	ShapeEncodedBackslash  = "encoded_backslash"
	ShapeRawBackslash      = "raw_backslash"
	ShapeEncodedDot        = "encoded_dot"
	ShapeDoubleEncoded     = "double_encoded"
	ShapeMatrixParam       = "matrix_param"
	ShapeTrailingSlash     = "trailing_slash"
	ShapeCaseVariant       = "case_variant"
	ShapeEncodedUnreserved = "encoded_unreserved"
	// ShapeControlChar: a raw tab/newline (which browsers
	// strip from URLs) or a percent-encoded control
	// character in the spelling.
	ShapeControlChar = "control_char"
	// ShapeLookalikeChar: a fullwidth, homoglyph or
	// format character spelling a plain letter
	// (ａdmin, аdmin, adm<ZWSP>in), raw or
	// percent-encoded. The template folds it to the
	// plain route, so without a shape the variant
	// was invisible and canonical-refused evidence
	// never promoted it.
	ShapeLookalikeChar = "lookalike_char"
	// ShapeEncodedDelimiter: an encoded ? or #
	// (%3f/%23) inside a segment, which a decoding
	// layer may read as the query/fragment boundary
	// the edge never saw.
	ShapeEncodedDelimiter = "encoded_delimiter"
	// ShapeTrailingDot: a segment ending in a dot
	// (/admin.), stripped before routing by
	// Windows/IIS-style stacks while prefix rules see a
	// different segment (2026-12-29 lane K).
	ShapeTrailingDot = "trailing_dot"
)

// loudShapes are the served shapes that make a
// variant-served entry loud: spellings whose only
// plausible purpose is to be read differently by
// two layers. The remaining shapes are also produced
// by innocent clients and proxies, so they stay
// quiet inventory until canonical-refused evidence
// promotes the entry.
var loudShapes = map[string]bool{
	ShapeDotDotSegment: true,
	ShapeEncodedSlash:  true,
	ShapeDoubleEncoded: true,
}

// Entry is one path-normalisation signal for one
// (method, canonical template) pair.
type Entry struct {
	Template string
	Method   string // uppercased request method
	Verdict  string
	Loud     bool
	// Shapes are the non-canonical spellings seen on
	// the contributing recordings, sorted.
	Shapes     []string
	Identities []string
	// Hits counts the contributing variant recordings
	// (served 2xx for the served verdicts, refused
	// 4xx for the refused verdict).
	Hits     int
	Statuses []int
	// VariantHits counts every variant recording of
	// the template, whatever its status.
	VariantHits int
	// CanonicalRefused counts canonical-spelling
	// recordings of the template refused 401/403
	// that bear on the contributing variants (for a
	// case-only variant, the differently-cased
	// twin's refusals; see Analyze).
	CanonicalRefused int
}

// Detail explains the entry in one sentence,
// value-free: shape names and counts only, never a
// recorded path.
func (e Entry) Detail() string {
	known := map[string]bool{}
	for _, s := range []string{ShapeDoubleSlash, ShapeDotSegment,
		ShapeDotDotSegment, ShapeEncodedSlash, ShapeEncodedBackslash,
		ShapeRawBackslash, ShapeEncodedDot, ShapeDoubleEncoded,
		ShapeMatrixParam, ShapeTrailingSlash, ShapeCaseVariant,
		ShapeEncodedUnreserved, ShapeControlChar,
		ShapeLookalikeChar, ShapeEncodedDelimiter,
		ShapeTrailingDot} {
		known[s] = true
	}
	var shapeNames, identities []string
	seenShape, seenID := map[string]bool{}, map[string]bool{}
	for _, s := range e.Shapes {
		if known[s] && !seenShape[s] {
			seenShape[s] = true
			shapeNames = append(shapeNames, s)
		}
	}
	for _, id := range e.Identities {
		if d := normalizeLabel(id); d != "" && !seenID[d] {
			seenID[d] = true
			identities = append(identities, d)
		}
	}
	// Hand-built entries cannot print negative or
	// inflated counts (wave-7 review).
	hits, variantHits, canonicalRefused := e.Hits, e.VariantHits, e.CanonicalRefused
	if hits < 0 {
		hits = 0
	}
	if variantHits < 0 {
		variantHits = 0
	}
	if hits > variantHits {
		hits = variantHits
	}
	if canonicalRefused < 0 {
		canonicalRefused = 0
	}
	shapes := strings.Join(shapeNames, ", ")
	seen := fmt.Sprintf("identities %s, statuses %s",
		strings.Join(identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictVariantServedCanonicalRefused:
		return fmt.Sprintf("non-canonical path spelling (%s) served 2xx while the canonical spelling was refused 401/403 for the same identity; %d served variant hit(s) of %d variant hit(s), canonical refused %d time(s), %s",
			shapes, hits, variantHits, canonicalRefused, seen)
	case VerdictVariantServed:
		if canonicalRefused > 0 {
			return fmt.Sprintf("non-canonical path spelling (%s) served 2xx with no same-identity canonical refusal recorded (canonical refused %d time(s) for other identities); %d served variant hit(s) of %d variant hit(s), %s",
				shapes, canonicalRefused, hits, variantHits, seen)
		}
		return fmt.Sprintf("non-canonical path spelling (%s) served 2xx with no canonical refusal recorded; %d served variant hit(s) of %d variant hit(s), %s",
			shapes, hits, variantHits, seen)
	case VerdictVariantRefused:
		return fmt.Sprintf("non-canonical path spelling (%s) seen only refused 4xx; %d refused variant hit(s) of %d variant hit(s), canonical refused %d time(s), %s",
			shapes, hits, variantHits, canonicalRefused, seen)
	}
	return seen
}

// isFormatRune reports format/bidi/variation runes that
// must never ride into output or split one spelling.
func isFormatRune(r rune) bool {
	return r == 0x00ad || r == 0x034f || r == 0x061c ||
		r == 0x115f || r == 0x1160 || r == 0x17b4 || r == 0x17b5 ||
		r == 0x180e || r >= 0x200b && r <= 0x200f ||
		r >= 0x202a && r <= 0x202e || r >= 0x2060 && r <= 0x2064 ||
		r >= 0x2066 && r <= 0x206f || r == 0xfeff || r == 0xffa0 ||
		r >= 0xfe00 && r <= 0xfe0f || r >= 0xe0100 && r <= 0xe01ef
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h', 'ԁ': 'd', 'ӏ': 'l',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w', 'Α': 'A', 'Β': 'B',
	'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N',
	'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
}

// foldLookalikes folds fullwidth ASCII and homoglyph
// letters to the Latin letter they imitate and drops
// format/bidi runes, so lookalike spellings aggregate
// with the plain spelling instead of splitting.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) || unicode.Is(unicode.Mn, r) ||
			unicode.Is(unicode.Me, r) {
			return -1
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if r == 0x3000 {
			return ' '
		}
		if f, ok := homoglyphs[r]; ok {
			return f
		}
		return r
	}, s)
}

var secretPrefixes = []string{
	"sk-live-", "sk-proj-", "sk-ant-", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "xoxe-", "-----begin", "akia", "asia", "aiza",
	"whsec_", "sk_live", "rk_live", "npm_", "hf_", "pypi-",
}

// containsSecretShape reports credential-shaped material
// glued anywhere in s, or a token/email-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lower, prefix) {
			// AKIA/ASIA/AIza count only at key length.
			if prefix == "akia" || prefix == "asia" || prefix == "aiza" {
				if len(s) < 16 {
					continue
				}
			}
			return true
		}
	}
	if strings.HasPrefix(lower, "sk-") && len(s) >= 12 {
		return true
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '\\' ||
			r == '|' || r == ',' || r == ';' || r == '='
	}) {
		if emailShaped(field) || models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func emailShaped(s string) bool {
	at := strings.LastIndex(s, "@")
	return at > 0 && at < len(s)-1 &&
		!strings.ContainsAny(s, " \t\r\n")
}

func hashSuffix(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// normalizeLabel folds lookalike/format spellings of one
// identity together (first field wins), so same-identity
// evidence cannot be dodged by respelling and a label
// cannot inject Detail lines. Secret/email-shaped and
// overlong labels render redacted/capped with a hash
// suffix, so distinct labels never merge.
func normalizeLabel(label string) string {
	folded := foldLookalikes(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, label))
	fields := strings.Fields(folded)
	if len(fields) == 0 {
		return ""
	}
	// Identity labels fold case (isolationguard
	// precedent): "Alice" and "alice" are one account,
	// so same-identity evidence cannot be dodged — or
	// split — by respelling the label's case.
	name := strings.ToLower(fields[0])
	if strings.ContainsAny(name, ",;=:") || containsSecretShape(name) {
		return "{redacted}~" + hashSuffix(name)
	}
	if runes := []rune(name); len(runes) > 128 {
		return string(runes[:128]) + "~" + hashSuffix(name)
	}
	return name
}

// normalizeMethod folds lookalikes, upper-cases and drops
// whitespace/control characters inside a method. A
// secret-shaped, oversized or non-method-shaped recorded
// method renders redacted instead of leaking.
func normalizeMethod(method string) string {
	folded := foldLookalikes(method)
	cleaned := strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, folded)
	upper := strings.ToUpper(cleaned)
	if upper == "" {
		return ""
	}
	if containsSecretShape(cleaned) || len(upper) > 16 ||
		strings.ContainsFunc(upper, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
		}) {
		return "{redacted}"
	}
	return upper
}

func joinStatuses(statuses []int) string {
	seen := map[int]bool{}
	var parts []string
	for _, s := range statuses {
		if s < 100 || s > 599 || seen[s] {
			continue
		}
		seen[s] = true
		parts = append(parts, strconv.Itoa(s))
	}
	return strings.Join(parts, ",")
}

// record is one exchange reduced to what the
// inventory needs: its method, canonical template,
// the shapes on its raw spelling, and whether the
// raw spelling already was the canonical one.
type record struct {
	method   string
	host     string // authority scope for evidence/twins; "" for relative
	template string
	identity string
	status   int
	shapes   map[string]bool
	// canonicalSpelling: the raw path already equalled
	// its canonical form (a leading slash supplied for
	// a relative recording does not count against it).
	canonicalSpelling bool
	// trailingCandidate: the raw path ended in a slash
	// the canonical form trims; the shape is only
	// granted once a canonical twin is recorded.
	trailingCandidate bool
}

func (r *record) isVariant() bool { return len(r.shapes) > 0 }

// Analyze inventories non-canonical path spellings
// in exchanges. One entry is emitted per (method,
// canonical template) that shows a variant spelling
// served or refused; a template whose variants were
// only redirected (3xx) or errored (5xx) emits
// nothing, as does a template recorded only in its
// canonical spelling.
func Analyze(exchanges []models.Exchange) []Entry {
	records := make([]*record, 0, len(exchanges))
	for _, e := range exchanges {
		method := normalizeMethod(e.Method)
		if method == "" {
			continue
		}
		raw, host, ok := rawPathHost(e.URL)
		if !ok || host == malformedHost {
			continue
		}
		canonical := canonicalPath(raw)
		rec := &record{
			method:   method,
			host:     host,
			template: templateOf(canonical),
			identity: normalizeLabel(e.IdentityLabel),
			status:   e.Status,
			shapes:   intrinsicShapes(raw),
		}
		rec.canonicalSpelling = raw == canonical ||
			(!strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, `\`) &&
				"/"+raw == canonical)
		rec.trailingCandidate = len(raw) > 1 &&
			strings.HasSuffix(raw, "/") && canonical != "/"
		records = append(records, rec)
	}

	applyTwinShapes(records)

	// Group by (method, template). Canonical-refused
	// evidence is gathered across groups because a
	// case variant's canonical twin lives under a
	// differently-cased template.
	type groupKey struct{ method, host, template string }
	groups := map[groupKey][]*record{}
	var order []groupKey
	for _, rec := range records {
		k := groupKey{rec.method, rec.host, rec.template}
		if _, seen := groups[k]; !seen {
			order = append(order, k)
		}
		groups[k] = append(groups[k], rec)
	}
	// Canonical-spelling refusals (401/403), indexed
	// for the two ways they can bear on a variant:
	// same template, or differently-cased twin
	// template (same lowercased template).
	refusedByTemplate := map[groupKey][]*record{}
	refusedByLower := map[groupKey][]*record{}
	for _, rec := range records {
		if !rec.canonicalSpelling || (rec.status != 401 && rec.status != 403) {
			continue
		}
		k := groupKey{rec.method, rec.host, rec.template}
		refusedByTemplate[k] = append(refusedByTemplate[k], rec)
		lk := groupKey{rec.method, rec.host, strings.ToLower(rec.template)}
		refusedByLower[lk] = append(refusedByLower[lk], rec)
	}

	out := make([]Entry, 0, len(order))
	for _, k := range order {
		var variants, served, refused []*record
		for _, rec := range groups[k] {
			if !rec.isVariant() {
				continue
			}
			variants = append(variants, rec)
			switch {
			case rec.status >= 200 && rec.status <= 299:
				served = append(served, rec)
			case rec.status >= 400 && rec.status <= 499:
				refused = append(refused, rec)
			}
		}
		if len(served) == 0 && len(refused) == 0 {
			continue
		}

		contributing := served
		verdict := VerdictVariantServed
		if len(served) == 0 {
			contributing = refused
			verdict = VerdictVariantRefused
		}

		// Which canonical refusals bear on the
		// contributing variants, and whether any of
		// them shares an identity with a served
		// variant — the bypass telltale. A variant
		// whose only shape is case_variant is judged
		// against the differently-cased twin's
		// refusals, not its own spelling's: the same
		// spelling refused once and served once is a
		// policy change, not a disagreement. A variant
		// with any other shape is judged against its
		// own template's canonical refusals as well.
		pool := map[*record]bool{}
		sameIdentity := false
		for _, v := range contributing {
			var bearing []*record
			if hasNonCaseShape(v) {
				bearing = append(bearing, refusedByTemplate[k]...)
			}
			if v.shapes[ShapeCaseVariant] {
				lk := groupKey{k.method, k.host, strings.ToLower(k.template)}
				for _, r := range refusedByLower[lk] {
					if r.template != k.template {
						bearing = append(bearing, r)
					}
				}
			}
			for _, r := range bearing {
				pool[r] = true
				if len(served) > 0 && v.identity != "" && r.identity == v.identity {
					sameIdentity = true
				}
			}
		}
		if len(served) > 0 && sameIdentity {
			verdict = VerdictVariantServedCanonicalRefused
		}

		entry := Entry{
			Template:         k.template,
			Method:           k.method,
			Verdict:          verdict,
			Hits:             len(contributing),
			VariantHits:      len(variants),
			CanonicalRefused: len(pool),
		}
		shapeSet := map[string]bool{}
		identitySet := map[string]bool{}
		statusSet := map[int]bool{}
		for _, v := range contributing {
			for shape := range v.shapes {
				shapeSet[shape] = true
			}
			if v.identity != "" {
				identitySet[v.identity] = true
			}
			statusSet[v.status] = true
		}
		for identity := range identitySet {
			entry.Identities = append(entry.Identities, identity)
		}
		for status := range statusSet {
			entry.Statuses = append(entry.Statuses, status)
		}
		for shape := range shapeSet {
			entry.Shapes = append(entry.Shapes, shape)
		}
		sort.Strings(entry.Shapes)
		sort.Strings(entry.Identities)
		sort.Ints(entry.Statuses)
		entry.Loud = verdict == VerdictVariantServedCanonicalRefused ||
			(verdict == VerdictVariantServed && anyLoud(entry.Shapes) &&
				!isStaticAsset(entry.Template))
		out = append(out, entry)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		// Same template on two hosts: order by volume so
		// the output is deterministic.
		return out[i].Hits > out[j].Hits
	})
	return out
}

// applyTwinShapes grants the two shapes that exist
// only against a recorded counterpart:
// trailing_slash, when the canonical twin without
// the slash was recorded for the same method and
// template, and case_variant, when a
// differently-cased twin template was recorded for
// the same method. The lowercase spelling is the
// canonical reference for case: it never carries
// the shape, so /admin stays canonical while /Admin
// is the variant; when no recorded spelling is the
// lowercase one (/Admin beside /ADMIN), every
// spelling is a variant of the others.
func applyTwinShapes(records []*record) {
	type groupKey struct{ method, host, template string }
	canonicalSeen := map[groupKey]bool{}
	templatesByLower := map[groupKey]map[string]bool{}
	for _, rec := range records {
		if rec.canonicalSpelling {
			canonicalSeen[groupKey{rec.method, rec.host, rec.template}] = true
		}
		lk := groupKey{rec.method, rec.host, strings.ToLower(rec.template)}
		if templatesByLower[lk] == nil {
			templatesByLower[lk] = map[string]bool{}
		}
		templatesByLower[lk][rec.template] = true
	}
	for _, rec := range records {
		if rec.trailingCandidate &&
			canonicalSeen[groupKey{rec.method, rec.host, rec.template}] {
			rec.shapes[ShapeTrailingSlash] = true
		}
		lk := groupKey{rec.method, rec.host, strings.ToLower(rec.template)}
		if len(templatesByLower[lk]) > 1 &&
			rec.template != strings.ToLower(rec.template) {
			rec.shapes[ShapeCaseVariant] = true
		}
	}
}

func hasNonCaseShape(rec *record) bool {
	for shape := range rec.shapes {
		if shape != ShapeCaseVariant {
			return true
		}
	}
	return false
}

func anyLoud(shapes []string) bool {
	for _, shape := range shapes {
		if loudShapes[shape] {
			return true
		}
	}
	return false
}

// rawPath extracts the path from a recorded URL exactly
// as spelled; see rawPathHost.
func rawPath(rawURL string) (string, bool) {
	path, _, ok := rawPathHost(rawURL)
	return path, ok
}

// rawPathHost extracts the path and authority host from a
// recorded URL exactly as spelled, without normalisation:
// scheme and host are stripped, query and fragment cut.
// net/url is deliberately not used — it resolves or
// re-encodes some spellings (dot segments, escapes) that
// this inventory exists to see. A scheme only counts at
// the very start ("://" later is path text), and backslash
// authorities (https:\\host\admin, \\host\admin) are
// authorities a browser resolves, not path segments. The
// host scopes canonical-refused evidence and twin shapes:
// a refusal on one host says nothing about another. A
// host-only URL yields "/"; a relative recording yields
// its path as written and no host; an empty URL yields
// ok=false.
func rawPathHost(rawURL string) (string, string, bool) {
	// Browsers strip leading/trailing C0 controls and
	// spaces from a URL before parsing it.
	s := strings.TrimFunc(rawURL, func(r rune) bool { return r <= 0x20 })
	s = stripTabsInAuthority(s)
	if s == "" {
		return "", "", false
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "", "", false
	}
	rest := ""
	scheme := ""
	// prefix re-attaches an authority-separator spelling
	// (backslash, or excess slashes) to the raw path so
	// the shape inventories instead of vanishing.
	prefix := ""
	if i := schemeAuthorityEnd(s); i >= 0 {
		rest = s[i:]
		scheme = strings.ToLower(s[:strings.Index(s, ":")])
		sep := s[strings.Index(s, ":")+1 : i]
		if strings.Contains(sep, `\`) {
			prefix = `\`
		} else if len(sep) > 2 {
			prefix = "/"
		}
	} else if len(s) >= 2 && isSlashByte(s[0]) && isSlashByte(s[1]) &&
		(s[0] == '\\' || s[1] == '\\') {
		// Backslash protocol-relative authority. A plain
		// "//" prefix is also an authority (below), but
		// "//admin" recorded against a known host is the
		// double-slash variant shape, and recordings do
		// not distinguish the two — the established
		// reading keeps "//" as path (see rawPath tests
		// for the protocol-relative pin, which carries a
		// dotted host). Dotted first segment decides.
		rest = s[2:]
	} else if strings.HasPrefix(s, "//") && looksLikeHost(firstSegment(s[2:])) {
		rest = s[2:]
	}
	if rest != "" || schemeAuthorityEnd(s) >= 0 {
		if j := strings.IndexAny(rest, `/\`); j >= 0 {
			return prefix + rest[j:], authorityHost(scheme, rest[:j]), true
		}
		return prefix + "/", authorityHost(scheme, rest), true
	}
	return s, "", true
}

// stripTabsInAuthority removes raw tab/CR/LF from the
// scheme and authority of s, as a browser's URL parser
// removes them everywhere, so "ht\ttps://exam\tple.com"
// scopes to the same host as the plain spelling instead
// of splitting evidence or mangling the template into a
// relative path. Tabs in the path itself are preserved:
// there they are the control_char variant shape.
func stripTabsInAuthority(s string) string {
	if !strings.ContainsAny(s, "\t\r\n") {
		return s
	}
	// stripped is s without tab/CR/LF; orig maps each
	// stripped offset back to its offset in s.
	var stripped strings.Builder
	orig := make([]int, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\t' || s[i] == '\r' || s[i] == '\n' {
			continue
		}
		stripped.WriteByte(s[i])
		orig = append(orig, i)
	}
	t := stripped.String()
	restStart := -1
	if i := schemeAuthorityEnd(t); i >= 0 {
		restStart = i
	} else if len(t) >= 2 && isSlashByte(t[0]) && isSlashByte(t[1]) &&
		(t[0] == '\\' || t[1] == '\\' || looksLikeHost(firstSegment(t[2:]))) {
		restStart = 2
	}
	if restStart < 0 {
		return s // relative path: every tab is path text
	}
	pathStart := len(t)
	if j := strings.IndexAny(t[restStart:], `/\`); j >= 0 {
		pathStart = restStart + j
	}
	if pathStart >= len(t) {
		return t
	}
	return t[:pathStart] + s[orig[pathStart]:]
}

func isSlashByte(b byte) bool { return b == '/' || b == '\\' }

func firstSegment(s string) string {
	if i := strings.IndexAny(s, `/\`); i >= 0 {
		return s[:i]
	}
	return s
}

// looksLikeHost reports whether a protocol-relative first
// segment is a host (dotted, or carrying a port/userinfo)
// rather than a double-slash path segment.
func looksLikeHost(seg string) bool {
	return strings.ContainsAny(seg, ".:@")
}

// schemeAuthorityEnd returns the index just past
// "scheme:" plus any run of slashes/backslashes when s
// starts with a scheme and an authority spelling
// (scheme://, scheme:\\, scheme:/\), or -1. A bare
// "scheme:path" with no slashes is not an authority URL
// here and stays a relative path spelling.
func schemeAuthorityEnd(s string) int {
	i := 0
	for i < len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.') {
			i++
			continue
		}
		break
	}
	if i == 0 || i >= len(s) || s[i] != ':' {
		return -1
	}
	j := i + 1
	for j < len(s) && isSlashByte(s[j]) {
		j++
	}
	if j == i+1 {
		return -1
	}
	return j
}

// authorityHost reduces an authority to its host scope:
// userinfo stripped, percent-decoded, lowercased,
// trailing dot trimmed, the scheme's default port
// dropped, and loopback spellings folded to "localhost"
// — one authority, however spelled, is one scope. A
// non-default port stays: a different port is a
// different origin.
const malformedHost = "\x00malformed"

func authorityHost(scheme, authority string) string {
	// Fullwidth separators (user＠host, host：443) fold
	// before the userinfo/port split, or one authority
	// scopes as two hosts and evidence splits.
	authority = foldLookalikes(authority)
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		authority = authority[i+1:]
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		if j := strings.Index(authority, "]"); j >= 0 {
			host = authority[:j+1]
			if rest := authority[j+1:]; strings.HasPrefix(rest, ":") {
				port = rest[1:]
			}
		}
	} else if i := strings.LastIndex(authority, ":"); i >= 0 {
		host, port = authority[:i], authority[i+1:]
	}
	host = strings.TrimRight(strings.ToLower(percentDecode(host)), ".")
	// UTS46 label separators: the ideographic full stops
	// name the same host as the ASCII dot, so evidence
	// scopes together (2026-12-29 lane AF second pass).
	host = strings.NewReplacer("\u3002", ".", "\uff61", ".").Replace(host)
	host = strings.TrimRight(host, ".")
	host = foldLookalikes(host)
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 0 || n > 65535 {
			return malformedHost
		}
		port = strconv.Itoa(n)
		if scheme == "http" && n == 80 || scheme == "https" && n == 443 {
			port = ""
		}
	}
	if strings.HasPrefix(host, "[") {
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				// An IPv4-mapped spelling ([::ffff:8.8.8.8])
				// is the dotted-quad host, one scope.
				host = v4.String()
			} else if ip.IsLoopback() {
				host = "localhost"
			} else {
				host = "[" + ip.String() + "]"
			}
		}
	} else if n, ok := parseAtonIPv4(host); ok {
		// inet_aton spellings (0x08080808, 8.8.2056, octal)
		// name the same host as the dotted quad; folding
		// only loopback left other hosts' evidence split.
		host = net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).String()
	} else if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = decoded
				}
			}
		}
		host = strings.Join(labels, ".")
		// A punycode label may decode to homoglyphs
		// (xn--80ak6aa92e is аррӏе); fold after decoding
		// so it scopes with the plain spelling.
		host = foldLookalikes(host)
	}
	if isLoopbackHost(host) {
		host = "localhost"
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492), bounded and total (redirect precedent).
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			tt := tmin
			if k > bias {
				tt = k - bias
				if tt > tmax {
					tt = tmax
				}
			}
			if digit < tt {
				break
			}
			w *= base - tt
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}

// isLoopbackHost reports whether a canonicalised host is
// a loopback spelling: localhost, *.localhost, ::1, an
// IPv4-mapped loopback, or a 127/8 address in dotted,
// shortened or integer inet_aton form.
func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "[::1]" || host == "[0:0:0:0:0:0:0:1]" {
		return true
	}
	inner := strings.Trim(host, "[]")
	if strings.HasPrefix(inner, "::ffff:") {
		inner = inner[len("::ffff:"):]
	}
	if n, ok := parseAtonIPv4(inner); ok {
		return n>>24 == 127
	}
	return false
}

// parseAtonIPv4 parses inet_aton IPv4 spellings (1-4
// parts, decimal/octal/hex) to a 32-bit address.
func parseAtonIPv4(s string) (uint32, bool) {
	parts := strings.Split(s, ".")
	if len(parts) > 4 {
		return 0, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return 0, false
		}
		v, err := strconv.ParseUint(part, 0, 32)
		if err != nil {
			// ParseUint base 0 rejects leading-zero
			// decimal with 8/9; aton reads it as octal
			// only when valid, else decimal in some
			// stacks — treat plain digits as decimal.
			v, err = strconv.ParseUint(part, 10, 32)
			if err != nil {
				return 0, false
			}
		}
		vals[i] = v
	}
	// Last part fills the remaining bytes.
	last := vals[len(vals)-1]
	remaining := 4 - (len(vals) - 1)
	if last >= 1<<(8*remaining) {
		return 0, false
	}
	var addr uint32
	for i := 0; i < len(vals)-1; i++ {
		if vals[i] > 255 {
			return 0, false
		}
		addr |= uint32(vals[i]) << (24 - 8*i)
	}
	addr |= uint32(last)
	return addr, true
}

// canonicalPath computes the canonical form of a raw
// path: percent-decode repeatedly (up to three
// passes, unwrapping double encoding), read
// backslashes as slashes, strip ;matrix parameters
// per segment, collapse repeated slashes, resolve
// "." and ".." segments (never above the root), and
// trim any trailing slash except at the root. Case
// is preserved. A relative path is canonicalised as
// if rooted at "/".
func canonicalPath(raw string) string {
	// Browsers strip raw tab/newline from URLs before
	// resolving them.
	decoded := wsStripReplacer.Replace(raw)
	for pass := 0; pass < 3; pass++ {
		next := percentDecode(decoded)
		if next == decoded {
			break
		}
		decoded = next
	}
	decoded = strings.ReplaceAll(decoded, `\`, "/")
	// Slash spellings some stacks fold to '/': overlong
	// UTF-8 (%c0%af, decoded to those raw bytes above),
	// IIS %u escapes, and unicode slash characters.
	decoded = strings.ReplaceAll(decoded, "\xc0\xaf", "/")
	decoded = strings.ReplaceAll(decoded, "\xc1\xaf", "/")
	decoded = strings.ReplaceAll(decoded, "\xc0\x9c", "/")
	decoded = strings.ReplaceAll(decoded, "\xc1\x9c", "/")
	// Overlong UTF-8 for '.' and ';' (%c0%ae, %c0%bb):
	// the same fold some stacks apply to the slash forms
	// above; without it %c0%ae%c0%ae was invisible here.
	decoded = strings.ReplaceAll(decoded, "\xc0\xae", ".")
	decoded = strings.ReplaceAll(decoded, "\xc0\xbb", ";")
	decoded = replaceUnicodeSlashes(decoded)
	decoded = strings.ReplaceAll(decoded, "．", ".")
	// Ideographic/halfwidth dots fold the same way
	// (2026-12-29 lane AX third pass).
	decoded = strings.ReplaceAll(decoded, "\u3002", ".")
	decoded = strings.ReplaceAll(decoded, "\uff61", ".")
	// Lookalike spellings fold to the plain route the
	// template already renders (ａdmin is /admin), and
	// an encoded ?/# cuts where a decoding layer may
	// read the query/fragment boundary. After the
	// overlong replacements above: folding first would
	// mangle their invalid-UTF-8 bytes to U+FFFD.
	decoded = foldLookalikes(decoded)
	if i := strings.IndexAny(decoded, "?#"); i >= 0 {
		decoded = decoded[:i]
	}
	var stack []string
	for _, seg := range strings.Split(decoded, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		// Trailing dots are stripped before routing by
		// Windows/IIS-style stacks (/admin. is /admin);
		// an all-dots segment keeps its dot-segment
		// reading above (2026-12-29 lane K).
		if trimmed := strings.TrimRight(seg, "."); trimmed != "" {
			seg = trimmed
		}
		switch seg {
		case "", ".":
			// Collapsed slash or current-directory
			// segment: no movement.
		case "..":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, seg)
		}
	}
	return "/" + strings.Join(stack, "/")
}

// percentDecode decodes one pass of %XX escapes.
// An incomplete or non-hex escape is left exactly
// as written.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') {
			// IIS %uXXXX: only the separator/dot code
			// points some stacks fold are decoded.
			switch strings.ToLower(s[i+2 : i+6]) {
			case "002f", "2215", "ff0f":
				b.WriteByte('/')
				i += 5
				continue
			case "005c", "ff3c":
				b.WriteByte('\\')
				i += 5
				continue
			case "002e":
				b.WriteByte('.')
				i += 5
				continue
			case "003f":
				b.WriteByte('?')
				i += 5
				continue
			case "0023":
				b.WriteByte('#')
				i += 5
				continue
			case "003b":
				b.WriteByte(';')
				i += 5
				continue
			}
		}
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := hexValue(s[i+1]); ok1 {
				if lo, ok2 := hexValue(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexValue(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// intrinsicShapes detects the shapes a raw spelling
// carries on its own, before twin-dependent shapes
// are considered. Encoded spellings are matched
// case-insensitively (%2f and %2F are one shape);
// dot segments are matched literally, so %2e%2e is
// encoded_dot, not dotdot_segment — the encoding is
// the shape, and it stays quiet until canonical
// evidence says otherwise.
func intrinsicShapes(raw string) map[string]bool {
	shapes := map[string]bool{}
	lower := strings.ToLower(raw)
	if strings.Contains(raw, "//") {
		shapes[ShapeDoubleSlash] = true
	}
	if strings.Contains(raw, `\`) {
		shapes[ShapeRawBackslash] = true
	}
	if strings.Contains(lower, "%2f") {
		shapes[ShapeEncodedSlash] = true
	}
	if strings.Contains(lower, "%5c") {
		shapes[ShapeEncodedBackslash] = true
	}
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%u002e") ||
		strings.Contains(lower, "%c0%ae") {
		shapes[ShapeEncodedDot] = true
	}
	if hasDoubleEncoding(lower) {
		shapes[ShapeDoubleEncoded] = true
	}
	if strings.Contains(raw, ";") || strings.Contains(lower, "%3b") ||
		strings.Contains(lower, "%c0%bb") ||
		strings.Contains(lower, "%u003b") {
		shapes[ShapeMatrixParam] = true
	}
	if strings.Contains(lower, "%c0%af") || strings.Contains(lower, "%c1%af") ||
		strings.Contains(lower, "%u002f") || strings.Contains(lower, "%u2215") ||
		strings.Contains(lower, "%uff0f") ||
		strings.ContainsAny(raw, "／∕＼") {
		shapes[ShapeEncodedSlash] = true
	}
	if strings.Contains(lower, "%c0%9c") || strings.Contains(lower, "%c1%9c") ||
		strings.Contains(lower, "%u005c") || strings.Contains(lower, "%uff3c") {
		shapes[ShapeEncodedBackslash] = true
	}
	// Percent-encoded fullwidth separators canonicalise to
	// the plain route but spell neither the unicode
	// character nor %2f/%2e (review 2026-12-28).
	if strings.Contains(lower, "%ef%bc%8f") ||
		strings.Contains(lower, "%e2%88%95") {
		shapes[ShapeEncodedSlash] = true
	}
	if strings.Contains(lower, "%ef%bc%bc") {
		shapes[ShapeEncodedBackslash] = true
	}
	if strings.Contains(lower, "%ef%bc%8e") {
		shapes[ShapeEncodedDot] = true
	}
	if strings.ContainsAny(raw, "\t\r\n") || hasEncodedControl(lower) {
		shapes[ShapeControlChar] = true
	}
	if hasEncodedUnreserved(lower) {
		shapes[ShapeEncodedUnreserved] = true
	}
	if strings.Contains(lower, "%3f") || strings.Contains(lower, "%23") ||
		strings.Contains(lower, "%u003f") || strings.Contains(lower, "%u0023") {
		shapes[ShapeEncodedDelimiter] = true
	}
	if hasLookalikeChar(raw) {
		shapes[ShapeLookalikeChar] = true
	}
	for _, seg := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '/' || r == '\\' || r == '／' || r == '∕' || r == '＼'
	}) {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if i := strings.Index(strings.ToLower(seg), "%3b"); i >= 0 {
			seg = seg[:i]
		}
		if i := strings.Index(strings.ToLower(seg), "%c0%bb"); i >= 0 {
			seg = seg[:i]
		}
		if i := strings.Index(strings.ToLower(seg), "%u003b"); i >= 0 {
			seg = seg[:i]
		}
		// Encoded dots spell the same segment: %2e%2e and
		// .%2e are dotdot segments, not a quieter shape.
		decodedSeg := strings.ReplaceAll(strings.ToLower(seg), "%2e", ".")
		decodedSeg = strings.ReplaceAll(decodedSeg, "%u002e", ".")
		decodedSeg = strings.ReplaceAll(decodedSeg, "%c0%ae", ".")
		decodedSeg = strings.ReplaceAll(decodedSeg, "%ef%bc%8e", ".")
		decodedSeg = strings.ReplaceAll(decodedSeg, "．", ".")
		decodedSeg = strings.ReplaceAll(decodedSeg, "\u3002", ".")
		decodedSeg = strings.ReplaceAll(decodedSeg, "\uff61", ".")
		switch decodedSeg {
		case ".":
			shapes[ShapeDotSegment] = true
		case "..":
			shapes[ShapeDotDotSegment] = true
		default:
			if strings.HasSuffix(decodedSeg, ".") &&
				strings.TrimRight(decodedSeg, ".") != "" {
				shapes[ShapeTrailingDot] = true
			}
		}
	}
	return shapes
}

// hasLookalikeChar reports a fullwidth, homoglyph or
// format character in the raw spelling or its
// percent-decoded form, excluding the fullwidth
// slash/dot spellings that carry their own shapes.
func hasLookalikeChar(raw string) bool {
	for _, s := range []string{raw, percentDecode(raw)} {
		for _, r := range s {
			switch r {
			case '／', '∕', '＼', '．':
				continue
			}
			if isFormatRune(r) || r >= 0xff01 && r <= 0xff5e ||
				r == 0x3000 {
				return true
			}
			if _, ok := homoglyphs[r]; ok {
				return true
			}
			if _, ok := foldExtraLetter(r); ok {
				return true
			}
			if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) {
				return true
			}
		}
	}
	return false
}

// hasEncodedControl reports whether the (lowercased)
// raw path percent-encodes a control character
// (%00-%1f, %7f): a spelling some layers strip or
// reject and others pass through.
func hasEncodedControl(lower string) bool {
	for i := 0; i+2 < len(lower); i++ {
		if lower[i] != '%' {
			continue
		}
		hi, ok1 := hexValue(lower[i+1])
		lo, ok2 := hexValue(lower[i+2])
		if !ok1 || !ok2 {
			continue
		}
		if c := hi<<4 | lo; c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// hasEncodedUnreserved reports whether the (lowercased)
// raw path percent-encodes an unreserved character
// (A-Z a-z 0-9 - _ . ~) other than the dot, which has
// its own shape: %61dmin for /admin. No legitimate
// client encodes unreserved characters; the spelling
// exists to be read differently by two layers. Quiet
// on its own — some frameworks emit it innocently.
func hasEncodedUnreserved(lower string) bool {
	for i := 0; i+2 < len(lower); i++ {
		if lower[i] != '%' {
			continue
		}
		hi, ok1 := hexValue(lower[i+1])
		lo, ok2 := hexValue(lower[i+2])
		if !ok1 || !ok2 {
			continue
		}
		c := hi<<4 | lo
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '~' {
			return true
		}
	}
	return false
}

// staticAssetExts are file extensions whose variant
// spellings are usually CDN/asset-routing artefacts
// (panel review 2026-12-12): a double slash in
// /images//logo.png is not an auth disagreement.
// Variant-served entries on static assets stay quiet
// unless canonical-refused evidence promotes them.
var staticAssetExts = []string{
	".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
	".css", ".js", ".mjs", ".map", ".woff", ".woff2",
	".ttf", ".eot", ".webp", ".avif", ".mp4", ".webm",
	".mp3", ".wav", ".pdf", ".txt", ".xml",
}

func isStaticAsset(template string) bool {
	lower := strings.ToLower(template)
	for _, ext := range staticAssetExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// hasDoubleEncoding reports whether the (lowercased)
// raw path contains %25 — an encoded percent sign —
// followed by two hex digits: the outer layer of a
// double-encoded character, as in %252f.
func hasDoubleEncoding(lower string) bool {
	for i := 0; i+4 < len(lower); i++ {
		if lower[i] == '%' && lower[i+1] == '2' && lower[i+2] == '5' {
			if _, ok1 := hexValue(lower[i+3]); ok1 {
				if _, ok2 := hexValue(lower[i+4]); ok2 {
					return true
				}
			}
		}
	}
	return false
}

// templateOf collapses ID-shaped segments of a
// canonical path to {id} and folds token-shaped
// segments, so one entry covers every object of a
// route and no recorded secret rides in a template.
func templateOf(canonical string) string {
	segments := []string{}
	for _, seg := range strings.Split(canonical, "/") {
		if seg == "" {
			continue
		}
		seg = scrubSegment(seg)
		switch {
		case hasControlOrInvalid(seg):
			// A decoded control character (or invalid
			// UTF-8) must never ride into a template:
			// it forges log lines and report rows.
			segments = append(segments, "{redacted}")
		case isIDShaped(seg):
			segments = append(segments, "{id}")
		default:
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	template := "/" + strings.Join(segments, "/")
	// Bound the rendered template (isolationguard
	// precedent): many short segments otherwise mint an
	// unbounded report string; the hash keeps distinct
	// long routes distinct groups.
	if runes := []rune(template); len(runes) > 512 {
		template = string(runes[:512]) + "~" + hashSuffix(template)
	}
	return template
}

var credentialNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "token": true,
	"secret": true, "api_key": true, "apikey": true, "auth": true,
	"session": true, "sessionid": true, "access_token": true,
	"client_secret": true, "user": true, "username": true,
	"root": true, "admin": true,
	// Hyphenated/compound spellings of the same names:
	// "private_key:<value>" rode into templates verbatim.
	"api-key": true, "x-api-key": true, "private_key": true,
	"private-key": true, "refresh_token": true, "refresh-token": true,
	"id_token": true, "access-token": true, "client-secret": true,
	"auth_token": true, "session_id": true, "session-id": true,
	"csrf_token": true, "xsrf_token": true, "bearer": true,
}

// scrubSegment keeps recorded secrets out of templates:
// format/bidi runes drop, credential name=value/name:
// pairs keep only the name, secret/email-shaped and
// overlong segments redact whole. Ordinary structure
// (password-reset, {userId}, en:us) stays readable.
func scrubSegment(seg string) string {
	seg = foldLookalikes(seg)
	if len([]rune(seg)) > 128 || containsSecretShape(seg) ||
		emailShaped(seg) {
		return "{redacted}"
	}
	for _, sep := range []string{"=", ":"} {
		if name, _, ok := strings.Cut(seg, sep); ok &&
			credentialNames[strings.ToLower(name)] {
			if sep == "=" {
				return name + "={redacted}"
			}
			return "{redacted}"
		}
	}
	return seg
}

func hasControlOrInvalid(seg string) bool {
	for _, r := range seg {
		if r < 0x20 || r == 0x7f || r == '�' {
			return true
		}
	}
	return false
}

func replaceUnicodeSlashes(s string) string {
	return perfReplacer1.Replace(s)
}

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number. Token-shaped segments are not IDs.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("／", "/", "∕", "/", "＼", "/")

// foldExtraLetter folds math/circled/squared/small-cap
// letter spellings to the ASCII letter they imitate
// (wave-7 review): a destructive verb spelled with them
// is the same verb to a normalising server.
func foldExtraLetter(r rune) (rune, bool) {
	for _, block := range []struct{ start, base rune }{
		{0x1d400, 'A'}, {0x1d41a, 'a'}, {0x1d434, 'A'}, {0x1d44e, 'a'},
		{0x1d468, 'A'}, {0x1d482, 'a'}, {0x1d504, 'A'}, {0x1d51e, 'a'},
		{0x1d538, 'A'}, {0x1d552, 'a'}, {0x1d56c, 'A'}, {0x1d586, 'a'},
		{0x1d5a0, 'A'}, {0x1d5ba, 'a'}, {0x1d5d4, 'A'}, {0x1d5ee, 'a'},
		{0x1d608, 'A'}, {0x1d622, 'a'}, {0x1d63c, 'A'}, {0x1d656, 'a'},
		{0x1d670, 'A'}, {0x1d68a, 'a'},
		{0x24b6, 'A'}, {0x24d0, 'a'}, {0x249c, 'a'},
		{0x1f130, 'A'}, {0x1f170, 'A'}, {0x1f1e6, 'A'},
	} {
		if r >= block.start && r < block.start+26 {
			return block.base + (r - block.start), true
		}
	}
	if r == 0x210e {
		return 'h', true
	}
	if small, ok := smallCaps[r]; ok {
		return small, true
	}
	return r, false
}

var smallCaps = map[rune]rune{
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z',
}
