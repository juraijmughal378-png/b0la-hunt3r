package mutation

// Mutation round 2 preparation (2026-12-22, Week 5 gap 9
// in docs/week5-fp-audit.md): verb-swap and
// content-type-swap PLANS.
//
// Round 1 (mutation.go) swaps the object ID inside the
// recorded request shape. Round 2 asks the orthogonal
// questions a BOLA/BFLA check must not miss:
//
//   - Verb swap: does the same object URL answer under a
//     different method than the one recorded? An endpoint
//     that authorises GET but forgets PUT/DELETE (or the
//     reverse) is a function-level authorisation hole.
//   - Content-type swap: does the same ID-bearing request
//     still bind the object when the body arrives as form,
//     XML or multipart instead of JSON? Parsers that bind
//     one encoding and authorise another are a classic
//     access-control bypass shape.
//
// This file is planning only: it builds deterministic plan
// entries and sends no traffic, exactly like round 1.
// Every entry carries its safety class and the oracle
// judge that must decide it, so a replay engine can gate
// execution before anything is sent:
//
//   - SafetySafe ("safe"): GET/HEAD/OPTIONS/QUERY class
//     (QUERY, RFC 10008 / OWASP WSTG APIT-02, is safe and
//     read-judged but body-carrying). No
//     state change is expected; judged by the read oracle
//     (did the other identity receive the owner's data?).
//   - SafetyDestructive ("destructive"): POST/PUT/PATCH/
//     DELETE class. RequiresAllowWrites is always true;
//     the entry must not run unless the operator has
//     explicitly enabled writes for the target. Judged by
//     the write oracle (did the owner's object actually
//     change / disappear, verified from the owner side?),
//     never by status code alone.
//
// Unknown or non-standard original methods fail closed:
// content-type entries for them are destructive/write,
// and TRACE/CONNECT are never proposed as swap targets.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Round 2 plan kinds.
const (
	KindVerbSwap        = "verb_swap"
	KindContentTypeSwap = "content_type_swap"
)

// Safety classes carried by every round 2 plan entry.
const (
	SafetySafe        = "safe"
	SafetyDestructive = "destructive"
)

// Oracle judges: which deterministic oracle must decide
// an entry's result. A read entry is confirmed only by
// the owner's private data reaching the other identity;
// a write entry only by an owner-side state change.
const (
	JudgeRead  = "read"
	JudgeWrite = "write"
)

// MaxRound2IDFields caps the ID fields a content-type
// plan carries over, mirroring MaxMutations: a body with
// dozens of ID-shaped fields must not fan out unbounded.
// Fields are kept in sorted order, so the cap is stable.
const MaxRound2IDFields = 32

// multipartBoundary is fixed so multipart plans are
// byte-for-byte deterministic across runs. If a field
// value happens to contain it, it is extended
// deterministically (see multipartBody) rather than
// randomised.
const multipartBoundary = "----b0la-hunt3r-round2-boundary"

// PlanEntry is one planned round 2 mutation. Method, URL,
// Body and ContentType are the full request to replay;
// Headers holds header overrides to apply on top of the
// replaying identity's own headers. SafetyClass,
// RequiresAllowWrites and OracleJudge are the gating and
// judging contract described at the top of this file.
// Fields names the ID fields carried over (content-type
// entries, sorted) or the parameter duplicated (duplicate
// ID-swap entries); nil otherwise. Carrier names where an
// operator's payload rides ("header:X-HTTP-Method-Override",
// "query:_method", "json:_method", "path", ...; empty for
// verb/content-type entries). TargetMethod is the verb a
// method-override entry tunnels through Method; empty
// when Method itself is the effective verb. SafetyClass
// classifies every verb that could act — carrier, target
// and any embedded method-override payload — see
// ValidatePlanEntry (wave 9C).
// Description names the swap without embedding any ID
// value.
type PlanEntry struct {
	Kind                string
	OriginalMethod      string
	Method              string
	TargetMethod        string
	Carrier             string
	URL                 string
	Body                string
	ContentType         string
	Headers             map[string]string
	SafetyClass         string
	RequiresAllowWrites bool
	OracleJudge         string
	Fields              []string
	Description         string
}

// verbSwapTargets is the deterministic candidate order:
// safe verbs first, then write verbs. QUERY (RFC 10008;
// OWASP WSTG APIT-02 lists it among the methods to test)
// is safe/read-judged but, unlike the other safe verbs,
// carries a body — see VerbSwapPlan. TRACE and CONNECT
// are deliberately absent.
var verbSwapTargets = []string{
	"GET", "HEAD", "OPTIONS", "QUERY", // safe / read
	"POST", "PUT", "PATCH", "DELETE", // destructive / write
}

// isSafeVerb reports whether method is in the safe
// (read-only by HTTP semantics) class. Anything else,
// including unknown verbs, is treated as a write.
func isSafeVerb(method string) bool {
	switch method {
	case "GET", "HEAD", "OPTIONS", "QUERY":
		return true
	}
	return false
}

// validMethodToken reports whether s is a plausible HTTP
// method token (RFC 9110 token characters). A recorded
// method that is not one cannot be planned around.
func validMethodToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' ||
			'0' <= c && c <= '9' ||
			strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
		if !ok {
			return false
		}
	}
	return true
}

// recordedContentType resolves the recording's
// Content-Type under every spelling a stack may
// normalise to it (hyphen or underscore, any case —
// wave 9C's header discipline). present reports a
// recorded header at all; ok is false when one is
// present but unusable as a baseline: duplicated
// (even identically — a repeated Content-Type is a
// list a parser may join or reject, so which essence
// the baseline bound is ambiguous), empty/redacted,
// or carrying control bytes HeaderValue would refuse.
// Callers must fail closed on !ok rather than treat
// the recording as content-type-less (wave 15B: a
// present-but-unreadable or underscore-spelled
// text/plain was previously read as "missing", and a
// JSON-shaped body was re-encoded over a baseline
// that was never JSON).
func recordedContentType(ex models.Exchange) (value string, present, ok bool) {
	for _, h := range ex.RequestHeaders {
		if !h.Present ||
			normalizeHeaderName(strings.TrimSpace(h.Name)) != "content-type" {
			continue
		}
		if present {
			return "", true, false // duplicate: ambiguous
		}
		present = true
		value = strings.TrimSpace(h.Value)
		if value == "" || !utf8.ValidString(value) {
			return "", true, false
		}
		for _, r := range value {
			if (r < 0x20 && r != '\t') || (r >= 0x7f && r <= 0x9f) ||
				r == 0x2028 || r == 0x2029 {
				return "", true, false
			}
		}
	}
	return value, present, true
}

// isJSONMediaType reports whether a recorded
// Content-Type value's essence is a JSON media type:
// application/json, or a structured-syntax suffix
// subtype (token/token+json with a non-empty token
// before the '+'). "application/+json" and
// "text/+json" are not media types and must not pass
// on the suffix alone (wave 15B).
func isJSONMediaType(contentType string) bool {
	essence, _, _ := strings.Cut(contentType, ";")
	essence = strings.ToLower(strings.TrimSpace(essence))
	typ, subtype, found := strings.Cut(essence, "/")
	if !found || !validMethodToken(typ) ||
		!validMethodToken(subtype) || strings.Contains(subtype, "/") {
		return false
	}
	if typ == "application" && subtype == "json" {
		return true
	}
	return strings.HasSuffix(subtype, "+json") &&
		len(subtype) > len("+json")
}

// VerbSwapPlan returns one entry per candidate verb
// other than the recorded method, in verbSwapTargets
// order (safe first). For a recorded GET that is HEAD,
// OPTIONS and QUERY (safe, read-judged) followed by POST,
// PUT, PATCH and DELETE (destructive, write-judged,
// RequiresAllowWrites). The URL is unchanged. GET/HEAD/
// OPTIONS entries carry no body — a read probe must not
// smuggle the recorded write payload — while write-verb
// entries carry the recorded body and its content type
// unchanged, so the only variable is the verb. QUERY is
// the exception among safe verbs: it is defined to carry
// a body, so its entry carries the recorded body and
// content type unchanged too (dropping them would test a
// different request than the one recorded); a QUERY
// entry whose recorded body has no usable content type
// (absent, ambiguous or unreadable) is refused rather
// than replayed under a guessed label. An
// entry whose carried URL/body embeds a
// method-override payload naming a different verb is
// dropped, not merely reclassed: the stack, not the
// swap, would pick the acting verb, so the result
// could not be attributed to the swapped verb (a
// DELETE swap carrying {"_method":"PUT"} may act as
// PUT). An embedded payload agreeing with the swap
// verb is kept and classed by every verb that could
// act (wave 9C). Write entries are also dropped when
// the recorded Content-Type is present but ambiguous
// or unreadable (recordedContentType): replaying the
// body under no, or a guessed, content type invents
// the baseline. Safe entries carry no body and are
// unaffected. It returns nil when the recording is
// not plannable (operatorBase: TRACE/CONNECT,
// non-http/https or credentialed URL), and its output
// is guarded like every other plan.
func VerbSwapPlan(ex models.Exchange) []PlanEntry {
	original, ok := operatorBase(ex)
	if !ok {
		return nil
	}
	origCT, _, ctOK := recordedContentType(ex)
	var out []PlanEntry
verbs:
	for _, verb := range verbSwapTargets {
		if verb == original {
			continue
		}
		e := PlanEntry{
			Kind:           KindVerbSwap,
			OriginalMethod: original,
			Method:         verb,
			URL:            ex.URL,
		}
		carriesBody := !isSafeVerb(verb) || verb == "QUERY"
		if carriesBody && ex.RequestBody != "" {
			if !ctOK || (verb == "QUERY" && origCT == "") {
				continue
			}
			e.Body = ex.RequestBody
			e.ContentType = origCT
			if origCT != "" {
				e.Headers = map[string]string{"Content-Type": origCT}
			}
		}
		for _, embedded := range embeddedOverrideVerbs(e) {
			if embedded != verb {
				continue verbs
			}
		}
		e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
			safetyForEntry(e)
		e.Description = fmt.Sprintf(
			"verb swap %s -> %s (%s, %s oracle)",
			original, verb, e.SafetyClass, e.OracleJudge)
		out = append(out, e)
	}
	return GuardPlan(out)
}

// idField is one ID-shaped scalar field lifted from a
// JSON body, with its value in canonical text form
// (strings verbatim, numbers as their JSON literal).
type idField struct {
	name  string
	value string
}

// isIDFieldName reports whether a JSON key names an
// object reference: "id"/"uuid"/"guid" alone, or ending
// in a separated or camel-case ID suffix ("owner_id",
// "account-id", "userId", "userID", "owner_uuid").
// Words that merely end in the letters, such as "valid"
// or "grid", are not ID fields.
func isIDFieldName(name string) bool {
	lower := strings.ToLower(name)
	switch lower {
	case "id", "uuid", "guid":
		return true
	}
	for _, sep := range []string{"_id", "-id", ".id", "_uuid", "-uuid", "_guid", "-guid"} {
		if strings.HasSuffix(lower, sep) && len(name) > len(sep) {
			return true
		}
	}
	// Camel-case suffix: ...Id / ...ID / ...Uuid / ...UUID
	// preceded by a lower-case letter or digit, so "userId"
	// counts but "valid" (all lower-case) does not.
	for _, suf := range []string{"Id", "ID", "Uuid", "UUID", "Guid", "GUID"} {
		if strings.HasSuffix(name, suf) && len(name) > len(suf) {
			prev := name[len(name)-len(suf)-1]
			if 'a' <= prev && prev <= 'z' || '0' <= prev && prev <= '9' {
				return true
			}
		}
	}
	return false
}

// jsonIDFields extracts the top-level ID-shaped scalar
// (string or number) fields of a JSON object body,
// sorted by field name and capped at MaxRound2IDFields.
// Nested objects, arrays, booleans and nulls are not
// carried: re-encoding them in form/XML/multipart would
// invent a shape the server never recorded. It returns
// nil for a non-object or invalid JSON body, or when no
// ID field is present. The body must be exactly one
// JSON object: trailing data (a second object, garbage)
// and duplicate top-level keys — escaped spellings
// included — are refused, because a map decode would
// silently keep the first object / last value while
// the baseline parser may have bound the other, so the
// re-encoding would carry an ID the recording never
// unambiguously named (wave 15B). Invalid UTF-8 is
// likewise refused rather than replacement-folded.
func jsonIDFields(body string) []idField {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" || trimmed[0] != '{' || !utf8.ValidString(trimmed) {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil
	}
	seen := map[string]bool{}
	var fields []idField
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil
		}
		name, ok := keyTok.(string)
		if !ok || seen[name] {
			return nil
		}
		seen[name] = true
		// Token-stream the value (Lane F perf): the old
		// RawMessage decode copied every top-level value,
		// including large nested non-ID containers, just
		// to discard most of them.
		valTok, err := dec.Token()
		if err != nil {
			return nil
		}
		switch v := valTok.(type) {
		case string:
			if isIDFieldName(name) && !credentialFieldName(name) {
				fields = append(fields, idField{name, v})
			}
		case json.Number:
			// Numbers keep their JSON literal.
			// Credential-named fields are never carried
			// into a re-encoded plan (2026-12-28).
			if isIDFieldName(name) && !credentialFieldName(name) {
				fields = append(fields, idField{name, v.String()})
			}
		case json.Delim:
			if err := skipJSONRest(dec, v); err != nil {
				return nil
			}
		default:
			// bool/null are not carried.
		}
		if len(fields) > 4*MaxRound2IDFields {
			// Keep only the smallest MaxRound2IDFields so
			// far: the final capped set is a subset of
			// those plus later fields, so a body with
			// thousands of ID fields does not retain them
			// all (Lane F perf). The cap outcome is
			// unchanged.
			sort.Slice(fields, func(a, b int) bool {
				return fields[a].name < fields[b].name
			})
			fields = fields[:MaxRound2IDFields]
		}
	}
	if tok, err := dec.Token(); err != nil {
		return nil
	} else if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return nil
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil // trailing data after the object
	}
	sort.Slice(fields, func(a, b int) bool { return fields[a].name < fields[b].name })
	if len(fields) > MaxRound2IDFields {
		fields = fields[:MaxRound2IDFields]
	}
	return fields
}

// formEncoding renders fields as
// application/x-www-form-urlencoded. url.Values.Encode
// sorts by key, so the output is deterministic.
func formEncoding(fields []idField) string {
	values := url.Values{}
	for _, f := range fields {
		values.Set(f.name, f.value)
	}
	return values.Encode()
}

// xmlName folds a field name into a valid XML element
// name: characters outside [A-Za-z0-9_.-] become '_',
// and a name not starting with a letter or '_' gains a
// '_' prefix.
func xmlName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' ||
			'0' <= r && r <= '9' || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := b.String()
	if s == "" || !(s[0] == '_' || 'a' <= s[0] && s[0] <= 'z' || 'A' <= s[0] && s[0] <= 'Z') {
		s = "_" + s
	}
	return s
}

// multipartName folds a field name for a part's
// Content-Disposition: quote, controls, DEL/C1 and
// bidi/format characters become '_', so a hostile key
// cannot break part framing or forge log lines through
// the body (wave 15B; previously only quote/CR/LF).
func multipartName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r == '"' || r < 0x20 || (r >= 0x7f && r <= 0x9f) ||
			r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			b.WriteByte('_')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// xmlEscaper escapes element text. CR is a character
// reference: a literal CR/CRLF would be normalised to
// LF by the XML parser, silently altering the ID.
var xmlEscaper = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;",
	`"`, "&quot;", "'", "&apos;", "\r", "&#xD;",
)

// xmlValueSafe reports whether value can ride in XML
// 1.0 element text at all: controls other than
// tab/LF/CR, U+FFFE/U+FFFF and invalid UTF-8 have no
// representation, character references included.
func xmlValueSafe(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') ||
			r == 0xfffe || r == 0xffff {
			return false
		}
	}
	return true
}

// xmlEncoding renders fields as a minimal XML document
// with one leaf element per field, in sorted order.
// ok is false — and the caller omits the XML entry —
// when a value has no XML 1.0 representation or two
// field names fold to the same element name
// ("a/b_id" and "a_b_id"): emitting either would send
// a document that does not carry the recorded IDs
// under distinguishable names (wave 15B).
func xmlEncoding(fields []idField) (body string, ok bool) {
	seen := map[string]bool{}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><request>`)
	for _, f := range fields {
		name := xmlName(f.name)
		if seen[name] || !xmlValueSafe(f.value) {
			return "", false
		}
		seen[name] = true
		b.WriteByte('<')
		b.WriteString(name)
		b.WriteByte('>')
		b.WriteString(xmlEscaper.Replace(f.value))
		b.WriteString("</")
		b.WriteString(name)
		b.WriteByte('>')
	}
	b.WriteString("</request>")
	return b.String(), true
}

// maxBoundaryExtensions bounds the deterministic
// boundary extension below. A value crafted as the
// boundary plus thousands of "-x" repeats would
// otherwise make the planner rescan it per extension
// (quadratic on a hostile recording); past the bound
// the multipart entry is omitted instead (wave 15B).
const maxBoundaryExtensions = 16

// multipartEncoding renders fields as multipart/form-data
// with the fixed boundary, one part per field in sorted
// order. It also returns the boundary actually used: if
// a value contains the fixed boundary, "-x" is appended
// until it does not, keeping the plan deterministic and
// the body parseable. Field names are folded by
// multipartName. ok is false — and the caller omits
// the multipart entry — when two names fold to the
// same part name or the boundary cannot be made
// collision-free within maxBoundaryExtensions.
func multipartEncoding(fields []idField) (body, boundary string, ok bool) {
	seen := map[string]bool{}
	for _, f := range fields {
		name := multipartName(f.name)
		if seen[name] {
			return "", "", false
		}
		seen[name] = true
	}
	boundary = multipartBoundary
	for extensions := 0; ; extensions++ {
		collision := false
		for _, f := range fields {
			if strings.Contains(f.value, boundary) {
				collision = true
				break
			}
		}
		if !collision {
			break
		}
		if extensions >= maxBoundaryExtensions {
			return "", "", false
		}
		boundary += "-x"
	}
	var b strings.Builder
	for _, f := range fields {
		name := multipartName(f.name)
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString(`Content-Disposition: form-data; name="` + name + "\"\r\n\r\n")
		b.WriteString(f.value)
		b.WriteString("\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.String(), boundary, true
}

// ContentTypeSwapPlan returns the recorded request
// re-encoded from JSON into, in order,
// application/x-www-form-urlencoded, application/xml and
// multipart/form-data, carrying exactly the same
// top-level ID fields (see jsonIDFields). Method and URL
// are unchanged, so each entry's safety class and oracle
// judge follow the recorded method: a write method makes
// every entry destructive/write/RequiresAllowWrites; a
// safe method keeps them safe/read; an unknown method
// fails closed as destructive/write. It returns nil when
// the body is not a JSON object with ID fields, or a
// recorded Content-Type is present and is not JSON
// (re-encoding a body that was never JSON would invent
// the baseline) — including a present-but-ambiguous or
// unreadable one, under any spelling
// (recordedContentType, wave 15B). A missing recorded
// Content-Type with a JSON-shaped body is accepted,
// mirroring round 1's formAllowed discipline. An
// encoding that cannot carry the fields faithfully
// (xmlEncoding / multipartEncoding ok=false) is
// omitted; the remaining encodings still plan, in the
// same relative order.
func ContentTypeSwapPlan(ex models.Exchange) []PlanEntry {
	original, ok := operatorBase(ex)
	if !ok {
		return nil
	}
	if ct, present, ctOK := recordedContentType(ex); present &&
		(!ctOK || !isJSONMediaType(ct)) {
		return nil
	}
	fields := jsonIDFields(ex.RequestBody)
	if len(fields) == 0 {
		return nil
	}
	names := make([]string, len(fields))
	for i, f := range fields {
		names[i] = f.name
	}
	encodings := []struct{ contentType, body string }{
		{"application/x-www-form-urlencoded", formEncoding(fields)},
	}
	if xmlBody, xmlOK := xmlEncoding(fields); xmlOK {
		encodings = append(encodings,
			struct{ contentType, body string }{"application/xml", xmlBody})
	}
	if multipartBody, boundary, mpOK := multipartEncoding(fields); mpOK {
		encodings = append(encodings, struct{ contentType, body string }{
			"multipart/form-data; boundary=" + boundary, multipartBody})
	}
	out := make([]PlanEntry, 0, len(encodings))
	for _, enc := range encodings {
		e := PlanEntry{
			Kind:           KindContentTypeSwap,
			OriginalMethod: original,
			Method:         original,
			URL:            ex.URL,
			Body:           enc.body,
			ContentType:    enc.contentType,
			Headers:        map[string]string{"Content-Type": enc.contentType},
			// Field names are metadata: fold control/bidi
			// bytes so a hostile JSON key cannot forge
			// log lines through Fields (wave 9C).
			Fields: cleanNames(names),
		}
		// Class covers the recorded method and any
		// override payload in the URL or re-encoded
		// body (safetyForEntry, wave 9C).
		e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge =
			safetyForEntry(e)
		e.Description = fmt.Sprintf(
			"content-type swap JSON -> %s carrying ID field(s) %s (%s, %s oracle)",
			strings.SplitN(enc.contentType, ";", 2)[0],
			strings.Join(cleanNames(names), ", "),
			e.SafetyClass, e.OracleJudge)
		out = append(out, e)
	}
	return GuardPlan(out)
}

// Round2Plan is the full round 2 plan for ex: verb swaps
// first (safe verbs before write verbs), then
// content-type swaps. Planning only — executing any
// entry, and honouring RequiresAllowWrites, is the
// replay engine's job.
func Round2Plan(ex models.Exchange) []PlanEntry {
	out := VerbSwapPlan(ex)
	out = append(out, ContentTypeSwapPlan(ex)...)
	return out
}

// planKey is a stable hash of an entry for
// determinism checks and deduplication: every field that
// changes what would be sent or how it is gated/judged,
// headers and fields included (headers sorted by name).
func planKey(e PlanEntry) string {
	// Length-prefixed fields (Lane F, see writeKeyField):
	// the old \x00-joined form let a body containing \x00
	// shift a field boundary and collide with a distinct
	// entry, which deduplication then dropped.
	h := sha256.New()
	for _, field := range []string{
		e.Kind, e.OriginalMethod, e.Method, e.TargetMethod,
		e.Carrier, e.URL, e.Body, e.ContentType,
		e.SafetyClass, e.OracleJudge,
	} {
		writeKeyField(h, field)
	}
	fmt.Fprintf(h, "%t;%d;", e.RequiresAllowWrites, len(e.Fields))
	for _, field := range e.Fields {
		writeKeyField(h, field)
	}
	names := make([]string, 0, len(e.Headers))
	for name := range e.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Fprintf(h, "%d;", len(names))
	for _, name := range names {
		writeKeyField(h, name)
		writeKeyField(h, e.Headers[name])
	}
	return hex.EncodeToString(h.Sum(nil))
}
