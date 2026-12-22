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
//   - SafetySafe ("safe"): GET/HEAD/OPTIONS class. No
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
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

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
// Headers holds the Content-Type override to apply (nil
// when the entry carries no body). SafetyClass,
// RequiresAllowWrites and OracleJudge are the gating and
// judging contract described at the top of this file.
// Fields names the ID fields carried over (content-type
// entries only, sorted; nil for verb entries).
// Description names the swap without embedding any ID
// value.
type PlanEntry struct {
	Kind                string
	OriginalMethod      string
	Method              string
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
// safe verbs first, then write verbs. TRACE and CONNECT
// are deliberately absent.
var verbSwapTargets = []string{
	"GET", "HEAD", "OPTIONS", // safe / read
	"POST", "PUT", "PATCH", "DELETE", // destructive / write
}

// isSafeVerb reports whether method is in the safe
// (read-only by HTTP semantics) class. Anything else,
// including unknown verbs, is treated as a write.
func isSafeVerb(method string) bool {
	switch method {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// safetyFor classifies a target method: safe verbs are
// read-judged and need no write permission; every other
// verb is destructive, write-judged and gated on
// allow-writes.
func safetyFor(method string) (class string, requiresAllowWrites bool, judge string) {
	if isSafeVerb(method) {
		return SafetySafe, false, JudgeRead
	}
	return SafetyDestructive, true, JudgeWrite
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

// VerbSwapPlan returns one entry per candidate verb
// other than the recorded method, in verbSwapTargets
// order (safe first). For a recorded GET that is HEAD
// and OPTIONS (safe, read-judged) followed by POST, PUT,
// PATCH and DELETE (destructive, write-judged,
// RequiresAllowWrites). The URL is unchanged. Safe-verb
// entries carry no body — a read probe must not smuggle
// the recorded write payload — while write-verb entries
// carry the recorded body and its content type
// unchanged, so the only variable is the verb. It
// returns nil when the recorded method is empty or not a
// valid token, or the URL is empty.
func VerbSwapPlan(ex models.Exchange) []PlanEntry {
	original := strings.ToUpper(strings.TrimSpace(ex.Method))
	if !validMethodToken(original) || ex.URL == "" {
		return nil
	}
	origCT, _ := models.HeaderValue(ex.RequestHeaders, "content-type")
	var out []PlanEntry
	for _, verb := range verbSwapTargets {
		if verb == original {
			continue
		}
		class, requires, judge := safetyFor(verb)
		e := PlanEntry{
			Kind:                KindVerbSwap,
			OriginalMethod:      original,
			Method:              verb,
			URL:                 ex.URL,
			SafetyClass:         class,
			RequiresAllowWrites: requires,
			OracleJudge:         judge,
			Description: fmt.Sprintf(
				"verb swap %s -> %s (%s, %s oracle)",
				original, verb, class, judge),
		}
		if !isSafeVerb(verb) && ex.RequestBody != "" {
			e.Body = ex.RequestBody
			e.ContentType = origCT
			if origCT != "" {
				e.Headers = map[string]string{"Content-Type": origCT}
			}
		}
		out = append(out, e)
	}
	return out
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
// ID field is present.
func jsonIDFields(body string) []idField {
	trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
	if trimmed == "" || trimmed[0] != '{' {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil
	}
	var fields []idField
	for name, v := range obj {
		if !isIDFieldName(name) {
			continue
		}
		switch value := v.(type) {
		case string:
			fields = append(fields, idField{name, value})
		case json.Number:
			fields = append(fields, idField{name, value.String()})
		}
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].name < fields[j].name })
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

var xmlEscaper = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;",
	`"`, "&quot;", "'", "&apos;",
)

// xmlEncoding renders fields as a minimal XML document
// with one leaf element per field, in sorted order.
func xmlEncoding(fields []idField) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><request>`)
	for _, f := range fields {
		name := xmlName(f.name)
		b.WriteByte('<')
		b.WriteString(name)
		b.WriteByte('>')
		b.WriteString(xmlEscaper.Replace(f.value))
		b.WriteString("</")
		b.WriteString(name)
		b.WriteByte('>')
	}
	b.WriteString("</request>")
	return b.String()
}

// multipartEncoding renders fields as multipart/form-data
// with the fixed boundary, one part per field in sorted
// order. It also returns the boundary actually used: if
// a value contains the fixed boundary, "-x" is appended
// until it does not, keeping the plan deterministic and
// the body parseable. Field names have quote/CR/LF folded
// to '_' so a hostile key cannot break part framing.
func multipartEncoding(fields []idField) (body, boundary string) {
	boundary = multipartBoundary
	for {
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
		boundary += "-x"
	}
	var b strings.Builder
	for _, f := range fields {
		name := strings.NewReplacer(`"`, "_", "\r", "_", "\n", "_").Replace(f.name)
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString(`Content-Disposition: form-data; name="` + name + "\"\r\n\r\n")
		b.WriteString(f.value)
		b.WriteString("\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.String(), boundary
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
// the baseline). A missing recorded Content-Type with a
// JSON-shaped body is accepted, mirroring round 1's
// formAllowed discipline.
func ContentTypeSwapPlan(ex models.Exchange) []PlanEntry {
	original := strings.ToUpper(strings.TrimSpace(ex.Method))
	if !validMethodToken(original) || ex.URL == "" {
		return nil
	}
	if ct, ok := models.HeaderValue(ex.RequestHeaders, "content-type"); ok {
		essence, _, _ := strings.Cut(ct, ";")
		essence = strings.ToLower(strings.TrimSpace(essence))
		if essence != "application/json" && !strings.HasSuffix(essence, "+json") {
			return nil
		}
	}
	fields := jsonIDFields(ex.RequestBody)
	if len(fields) == 0 {
		return nil
	}
	names := make([]string, len(fields))
	for i, f := range fields {
		names[i] = f.name
	}
	class, requires, judge := safetyFor(original)
	multipartBody, boundary := multipartEncoding(fields)
	encodings := []struct{ contentType, body string }{
		{"application/x-www-form-urlencoded", formEncoding(fields)},
		{"application/xml", xmlEncoding(fields)},
		{"multipart/form-data; boundary=" + boundary, multipartBody},
	}
	out := make([]PlanEntry, 0, len(encodings))
	for _, enc := range encodings {
		out = append(out, PlanEntry{
			Kind:                KindContentTypeSwap,
			OriginalMethod:      original,
			Method:              original,
			URL:                 ex.URL,
			Body:                enc.body,
			ContentType:         enc.contentType,
			Headers:             map[string]string{"Content-Type": enc.contentType},
			SafetyClass:         class,
			RequiresAllowWrites: requires,
			OracleJudge:         judge,
			Fields:              append([]string(nil), names...),
			Description: fmt.Sprintf(
				"content-type swap JSON -> %s carrying ID field(s) %s (%s, %s oracle)",
				strings.SplitN(enc.contentType, ";", 2)[0],
				strings.Join(names, ", "), class, judge),
		})
	}
	return out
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

// planKey is a stable serialisation of an entry for
// determinism checks in tests.
func planKey(e PlanEntry) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%t\x00%s\x00%s",
		e.Kind, e.OriginalMethod, e.Method, e.URL, e.Body,
		e.ContentType, e.RequiresAllowWrites, e.SafetyClass,
		e.OracleJudge)
	return b.String()
}
