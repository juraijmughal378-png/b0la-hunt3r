// Package actionlevel is the action-level BOLA inventory over
// recorded traffic: the build of 2026-12-08, from that day's
// research note (hidden_files/research/research-2026-12-08.md
// §1–2).
//
// Kaur (2026) classified 107 HackerOne IDOR / improper-access-
// control disclosures and found Action-Level Object BOLA —
// unauthorised state-changing actions on another user's
// object — is 41.7% of confirmed cases: the severe half of
// the problem is writes, not reads. The vibe-eval CRUD study
// adds the verb weighting: PUT is the most frequent BOLA verb
// (it replaces the whole row and ownership is rarely
// re-checked), then PATCH, with DELETE moderate and POST low.
// A route can be safe on GET and broken on PUT, so verb
// coverage has to be inventoried per object family, not
// assumed from the read path.
//
// For each object family in the recordings (the path template
// up to the last ID-shaped segment, e.g. /api/documents/{id}),
// the module records which state-changing verbs were ever
// exercised on its objects (PUT/PATCH/DELETE, plus POST
// sub-actions such as /documents/{id}/share), by which
// identities, and with what outcomes. A write is
// cross-identity when another identity also touched the same
// object in the recordings — the offline-measurable shadow of
// "someone else's object". The module also records whether a
// successful cross-identity write was ever re-read afterwards
// by a different identity (Excession Labs' rule: verify
// changes from the owner's account; a status code alone does
// not prove a check passed).
//
// Object IDs are anchored in the URL path only — the firm
// attribution, as in secondpath. Body/query IDs are not
// followed here: a write names its object in the path, and
// guessing ownership from a bare body "id" would invent
// cross-identity writes that never happened. The same object
// reached through a different route prefix is a different
// family here; that axis belongs to secondpath. Collection
// creates (POST /api/documents with no object ID) are not
// action-level writes and are not counted.
//
// Verdicts per family:
//   - write_cross_identity_succeeded: at least one
//     cross-identity write returned 2xx — the loudest signal
//     this module can raise from recordings alone.
//   - write_cross_identity_refused: cross-identity writes
//     were attempted and every one was refused (401/403/404)
//     — evidence a check exists on the write path.
//   - write_cross_identity_inconclusive: cross-identity
//     writes were attempted, none succeeded, but not every
//     one was refused either (a 400/409/5xx says nothing
//     about the authorisation check).
//   - write_own_identity_only: writes were observed, but
//     never on an object another identity also touched — the
//     write path is untested cross-identity.
//   - write_unexercised: reads were observed and no
//     state-changing verb ever was — the severe half of the
//     family is completely uninventoried.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk rule. The
// module cannot prove the object belonged to the other
// identity: it may be shared, public, or transferred, and a
// 2xx write may have changed nothing. Confirmation needs
// canary objects, cross-identity replay (Week 3 traffic,
// stopped by the user) and the Week 4 oracle verifying the
// change from the owner's account.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Values are never
// recorded — only templates, verbs, identities and counts.
package actionlevel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictCrossWriteSucceeded    = "write_cross_identity_succeeded"
	VerdictCrossWriteInconclusive = "write_cross_identity_inconclusive"
	VerdictCrossWriteRefused      = "write_cross_identity_refused"
	VerdictOwnOnly                = "write_own_identity_only"
	VerdictUnexercised            = "write_unexercised"
)

// verbPriority orders the state-changing verbs by observed
// BOLA frequency (research-2026-12-08 §2): PUT first, then
// PATCH, DELETE, and POST sub-actions last.
var verbPriority = []string{"PUT", "PATCH", "DELETE", "POST"}

func isWriteVerb(method string) bool {
	switch method {
	case "PUT", "PATCH", "DELETE", "POST":
		return true
	}
	return false
}

func isReadVerb(method string) bool {
	return method == "GET" || method == "HEAD"
}

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// foldLookalikeRune folds fullwidth ASCII and Cyrillic/
// Greek homoglyph letters to the Latin letter they imitate
// and drops format/bidi characters, so spelling variants
// of one identity, method, host or route word aggregate
// instead of fabricating a cross-identity write or
// splitting a family (2026-12-19 hardening; sibling
// shadow/tenantid direction).
func foldLookalikeRune(r rune) rune {
	switch {
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	case r == 0x3000:
		return ' '
	case r == 0x00ad || r == 0x061c || r == 0x180e || r == 0x034f ||
		r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
		r >= 0x2060 && r <= 0x2064 || r >= 0x2066 && r <= 0x206f ||
		r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
		return -1
	}
	if folded, ok := homoglyphs[r]; ok {
		return folded
	}
	return r
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S', 'Ј': 'J',
	'ο': 'o', 'ρ': 'p', 'τ': 't', 'ν': 'v', 'κ': 'k', 'ι': 'i', 'ω': 'w',
	'α': 'a', 'ε': 'e', 'χ': 'x',
}

func foldLookalikes(s string) string {
	return strings.Map(foldLookalikeRune, s)
}

// containsSecretShape reports whether s carries a
// credential-shaped value anywhere (provider prefix glued
// to other text, or a token/email-shaped field).
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-live-", "sk-proj-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxr-",
		"akia", "asia", "aiza",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '|' || r == ',' || r == ';' || r == '{' || r == '}'
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
		if at := strings.LastIndex(field, "@"); at > 0 && strings.Contains(field[at:], ".") {
			return true // email-shaped
		}
	}
	return false
}

// normalizeLabel folds an identity label to its first
// field, lookalike/format-folded and lower-cased: padded
// or lookalike spellings of one identity aggregate
// instead of fabricating a cross-identity write, and no
// label can inject Detail lines. The result is the
// identity key; displayLabel renders it safely.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return foldLookalikeRune(r)
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return strings.ToLower(fields[0])
	}
	return ""
}

// displayLabel renders an identity key without leaking
// secret/email-shaped labels; a short hash keeps
// distinct secret labels distinct records.
func displayLabel(key string) string {
	if containsSecretShape(key) {
		sum := sha256.Sum256([]byte(key))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	if runes := []rune(key); len(runes) > 128 {
		return string(runes[:128])
	}
	return key
}

// normalizeMethod upper-cases a method, folding
// lookalikes and dropping whitespace/format/control
// characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return foldLookalikeRune(r)
	}, method)
	return strings.ToUpper(method)
}

var overrideBodyRe = regexp.MustCompile(`(?i)"(?:_method|method_override)"\s*:\s*"([A-Za-z]+)"`)

// effectiveMethod applies method-override tunnelling
// (_method / method_override in query or body): a GET or
// POST tunnelling a state-changing verb exercised that
// verb. Override to a safe/junk verb changes nothing —
// the recorded verb stands.
func effectiveMethod(ex models.Exchange, method string) string {
	if method != "GET" && method != "HEAD" && method != "POST" {
		return method
	}
	override := ""
	if parsed, err := url.Parse(strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(ex.URL)); err == nil {
		for name, values := range parsed.Query() {
			if strings.EqualFold(name, "_method") || strings.EqualFold(name, "method_override") {
				if len(values) > 0 {
					override = values[0]
				}
			}
		}
	}
	if override == "" && ex.RequestBody != "" {
		body := strings.TrimPrefix(ex.RequestBody, "\ufeff")
		if len(body) > 1<<20 {
			body = body[:1<<20]
		}
		if m := overrideBodyRe.FindStringSubmatch(body); m != nil {
			override = m[1]
		} else {
			for _, pair := range strings.FieldsFunc(body, func(r rune) bool { return r == '&' || r == ';' }) {
				name, value, found := strings.Cut(pair, "=")
				if found && (strings.EqualFold(name, "_method") || strings.EqualFold(name, "method_override")) {
					if decoded, err := url.QueryUnescape(value); err == nil {
						override = decoded
					} else {
						override = value
					}
				}
			}
		}
	}
	switch verb := normalizeMethod(override); verb {
	case "PUT", "PATCH", "DELETE", "POST":
		return verb
	}
	return method
}

// pathSegments returns the URL path segments of an
// exchange, judged as a browser/server pair would:
// tab/newline stripped, backslashes read as slashes for
// http(s), matrix parameters dropped (a ;jsessionid=
// value is never route structure and never recorded),
// control characters stripped, and dot segments
// resolved so spelling variants of one family group.
func pathSegments(rawURL string) []string {
	rawURL = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(rawURL)
	lower := strings.ToLower(rawURL)
	if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
		rawURL = strings.ReplaceAll(rawURL, "\\", "/")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return foldLookalikeRune(r)
		}, seg)
		switch seg {
		case "":
		case ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, seg)
		}
	}
	return out
}

// canonicalOrigin renders scheme://host[:port] with
// spelling variants folded (case, fullwidth, trailing
// dots, leading-zero/default ports, loopback and
// IPv4-mapped spellings). ok is false for a malformed
// recording (out-of-range port). Hostless recordings
// keep the empty origin.
func canonicalOrigin(rawURL string) (string, bool) {
	rawURL = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(rawURL)
	if lower := strings.ToLower(rawURL); strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
		rawURL = strings.ReplaceAll(rawURL, "\\", "/")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	host := foldLookalikes(parsed.Hostname())
	if host == "" {
		return "", true
	}
	host = strings.TrimRight(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else if v4 := ip.To4(); v4 != nil {
			host = v4.String()
		} else {
			host = ip.String()
		}
	}
	origin := strings.ToLower(foldLookalikes(parsed.Scheme)) + "://" + host
	if port := parsed.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n > 65535 {
			return "", false
		}
		if !(parsed.Scheme == "http" && n == 80 || parsed.Scheme == "https" && n == 443) {
			origin += ":" + strconv.Itoa(n)
		}
	}
	return origin, true
}

var (
	prefixedIDRe = regexp.MustCompile(`^[A-Za-z]{2,}(?:[-_]\d+)+$`)
	hexIDRe      = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)
	signedIDRe   = regexp.MustCompile(`^[+-]\d+$`)
)

// canonicalObjectID recognises one path segment as an
// object ID and returns its canonical spelling plus any
// structural suffix (":cancel" custom method, ".json"
// extension). Prefixed sequential IDs (usr_41, doc-9,
// inv-2026-001), signed, hex, braced/URN UUID and
// parenthesised spellings name objects too; pagination
// prefixes do not.
func canonicalObjectID(segment string) (id, suffix string, ok bool) {
	seg := segment
	for len(seg) >= 2 {
		if (seg[0] == '(' && seg[len(seg)-1] == ')') ||
			(seg[0] == '[' && seg[len(seg)-1] == ']') {
			seg = seg[1 : len(seg)-1]
			continue
		}
		break
	}
	if strings.HasPrefix(strings.ToLower(seg), "urn:uuid:") {
		seg = seg[len("urn:uuid:"):]
	}
	if len(seg) >= 2 && seg[0] == '{' && seg[len(seg)-1] == '}' && uuidRe.MatchString(seg[1:len(seg)-1]) {
		seg = seg[1 : len(seg)-1]
	}
	// Colon custom method / extension suffix on an ID.
	for _, sep := range []string{":", "."} {
		if i := strings.LastIndex(seg, sep); i > 0 {
			head, tail := seg[:i], seg[i+1:]
			if tail != "" && strings.IndexFunc(tail, func(r rune) bool {
				return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
			}) < 0 {
				if id, _, headOK := canonicalObjectID(head); headOK {
					return id, sep + tail, true
				}
			}
		}
	}
	switch {
	case numericRe.MatchString(seg):
		id = strings.TrimLeft(seg, "0")
		if id == "" {
			id = "0"
		}
		return id, "", true
	case uuidRe.MatchString(seg), objectIDRe.MatchString(seg):
		return strings.ToLower(seg), "", true
	case signedIDRe.MatchString(seg):
		sign, digits := "", seg
		if seg[0] == '-' {
			sign = "-"
		}
		digits = strings.TrimLeft(seg[1:], "0")
		if digits == "" {
			digits = "0"
			sign = ""
		}
		return sign + digits, "", true
	case hexIDRe.MatchString(seg):
		if n, err := strconv.ParseUint(seg[2:], 16, 64); err == nil {
			return strconv.FormatUint(n, 10), "", true
		}
		return strings.ToLower(seg), "", true
	case prefixedIDRe.MatchString(seg):
		prefix := seg[:strings.IndexFunc(seg, func(r rune) bool { return r == '-' || r == '_' })]
		if strings.EqualFold(prefix, "page") || strings.EqualFold(prefix, "pagination") {
			return "", "", false
		}
		// 041 and 41 are one object under the same prefix.
		parts := regexp.MustCompile(`\d+`).ReplaceAllStringFunc(seg, func(d string) string {
			d = strings.TrimLeft(d, "0")
			if d == "" {
				return "0"
			}
			return d
		})
		return parts, "", true
	case models.IsOpaqueIDSegment(seg):
		return seg, "", true
	}
	return "", "", false
}

func isIDShaped(segment string) bool {
	_, _, ok := canonicalObjectID(segment)
	return ok
}

// displaySegment renders one template segment: secret
// shapes and credential pairs redact, IDs fold to {id}
// keeping a structural suffix, oversized segments fold.
func displaySegment(segment string) string {
	if containsSecretShape(segment) {
		return "{redacted}"
	}
	if name, _, found := strings.Cut(segment, "="); found {
		switch strings.ToLower(name) {
		case "password", "passwd", "token", "secret", "api_key", "apikey", "auth", "session", "credential":
			return "{redacted}"
		}
	}
	if _, _, ok := canonicalObjectID(segment); ok {
		// A ":cancel" custom method or ".json" extension
		// is a sub-action on the object, like /9/share:
		// same family, suffix not part of the template.
		return "{id}"
	}
	if len([]rune(segment)) > 128 {
		return "{redacted}"
	}
	return models.FoldPathSegment(segment)
}

// familyOf derives the object family from a URL: the
// canonical origin, the template up to and including
// the last ID-shaped segment (/api/documents/9/share →
// /api/documents/{id}), the collection segment before
// that ID, and the canonical object ID itself. ok is
// false when the path names no object or the recording
// is malformed. Same path on different origins is a
// different family — merging would fabricate
// cross-identity writes between unrelated objects.
func familyOf(rawURL string) (origin, template, collection, objectID string, ok bool) {
	origin, originOK := canonicalOrigin(rawURL)
	if !originOK {
		return "", "", "", "", false
	}
	segments := pathSegments(rawURL)
	last := -1
	for i, seg := range segments {
		if isIDShaped(seg) {
			last = i
		}
	}
	if last < 0 {
		return "", "", "", "", false
	}
	parts := make([]string, 0, last+1)
	for i := 0; i <= last; i++ {
		parts = append(parts, displaySegment(segments[i]))
	}
	collection = "/"
	if last > 0 {
		collection = displaySegment(segments[last-1])
	}
	objectID, _, _ = canonicalObjectID(segments[last])
	return origin, "/" + strings.Join(parts, "/"), collection, objectID, true
}

// displayTemplate bounds a rendered template; the
// family key keeps the full spelling so distinct
// families never merge through truncation.
func displayTemplate(template string) string {
	if len(template) <= 512 {
		return template
	}
	return template[:500] + "/{redacted}"
}

// VerbStat is one state-changing verb's record within a
// family: attempts, outcomes, and the cross-identity split.
type VerbStat struct {
	Verb           string
	Attempts       int
	Successes      int
	Refusals       int
	CrossAttempts  int
	CrossSuccesses int
	CrossRefusals  int
	Identities     []string
}

// Family is one object family's action-level record: verb
// coverage, cross-identity write evidence, and the verdict.
type Family struct {
	Template              string
	Collection            string
	Objects               int
	Identities            []string
	Reads                 int
	Writes                int
	CrossWrites           int
	CrossWriteSuccesses   int
	CrossWriteRefusals    int
	RereadAfterCrossWrite bool
	Verbs                 []VerbStat
	Verdict               string
}

// Detail explains the family in one sentence.
func (f Family) Detail() string {
	verbs := []string{}
	for _, v := range f.Verbs {
		verbs = append(verbs, foldLookalikes(v.Verb))
	}
	template := foldLookalikes(f.Template)
	coverage := "no state-changing verb was ever exercised"
	if len(verbs) > 0 {
		coverage = "state-changing verbs exercised: " + strings.Join(verbs, ", ")
	}
	switch f.Verdict {
	case VerdictCrossWriteSucceeded:
		reread := "and no later re-read by another identity verified the change"
		if f.RereadAfterCrossWrite {
			reread = "and a later re-read by another identity followed it"
		}
		return fmt.Sprintf("%s: %d cross-identity write(s) returned 2xx on objects another identity also touched (%s); %s — ownership is not proven by recordings, the oracle must confirm the change from the owner's account", template, f.CrossWriteSuccesses, coverage, reread)
	case VerdictCrossWriteRefused:
		return fmt.Sprintf("%s: %d cross-identity write(s) attempted, every one refused (401/403/404) — evidence a check exists on the write path (%s)", template, f.CrossWrites, coverage)
	case VerdictCrossWriteInconclusive:
		return fmt.Sprintf("%s: %d cross-identity write(s) attempted, none succeeded but not every one was refused — the non-refusal outcomes say nothing about the authorisation check (%s)", template, f.CrossWrites, coverage)
	case VerdictOwnOnly:
		return fmt.Sprintf("%s: %d write(s) observed, never on an object another identity also touched — the write path is untested cross-identity (%s)", template, f.Writes, coverage)
	default:
		return fmt.Sprintf("%s: %d read(s) observed and %s — the severe half of this family is uninventoried", template, f.Reads, coverage)
	}
}

// touch is one recorded exchange reduced to what the
// inventory needs, kept in recording order for the re-read
// check.
type touch struct {
	family   string
	object   string
	identity string
	method   string
	status   int
}

// Analyze inventories the action-level record of every object
// family in the recordings, in verdict-severity order, then
// template order.
func Analyze(exchanges []models.Exchange) []Family {
	// First pass: reduce exchanges to anchored touches and
	// learn which identities touched each object.
	touches := []touch{}
	collections := map[string]string{}
	objectIdentities := map[string]map[string]bool{}
	for _, ex := range exchanges {
		method := effectiveMethod(ex, normalizeMethod(ex.Method))
		if !isReadVerb(method) && !isWriteVerb(method) {
			continue
		}
		origin, template, collection, objectID, ok := familyOf(ex.URL)
		if !ok {
			continue
		}
		familyKey := origin + "\x00" + template
		key := familyKey + "\x00" + objectID
		identity := normalizeLabel(ex.IdentityLabel)
		touches = append(touches, touch{
			family:   familyKey,
			object:   key,
			identity: identity,
			method:   method,
			status:   ex.Status,
		})
		collections[familyKey] = collection
		if identity != "" {
			if objectIdentities[key] == nil {
				objectIdentities[key] = map[string]bool{}
			}
			objectIdentities[key][identity] = true
		}
	}

	// Second pass: aggregate per family. A write is
	// cross-identity when some other identity also touched
	// the same object anywhere in the recordings.
	type verbAgg struct {
		stat       VerbStat
		identities map[string]bool
	}
	type familyAgg struct {
		family     Family
		objects    map[string]bool
		identities map[string]bool
		verbs      map[string]*verbAgg
	}
	families := map[string]*familyAgg{}
	order := []string{}
	get := func(familyKey string) *familyAgg {
		fa, ok := families[familyKey]
		if !ok {
			_, template, _ := strings.Cut(familyKey, "\x00")
			fa = &familyAgg{
				family:     Family{Template: displayTemplate(template), Collection: collections[familyKey]},
				objects:    map[string]bool{},
				identities: map[string]bool{},
				verbs:      map[string]*verbAgg{},
			}
			families[familyKey] = fa
			order = append(order, familyKey)
		}
		return fa
	}
	// Successful cross-identity writers per object, in
	// recording order, for the re-read check: a read by a
	// different labelled identity after such a write.
	crossWriters := map[string]map[string]bool{}
	for _, t := range touches {
		fa := get(t.family)
		fa.objects[t.object] = true
		if t.identity != "" {
			fa.identities[t.identity] = true
		}
		if isReadVerb(t.method) {
			fa.family.Reads++
			if t.identity != "" && isSuccess(t.status) {
				for writer := range crossWriters[t.object] {
					if writer != t.identity {
						fa.family.RereadAfterCrossWrite = true
						break
					}
				}
			}
			continue
		}
		fa.family.Writes++
		va, ok := fa.verbs[t.method]
		if !ok {
			va = &verbAgg{stat: VerbStat{Verb: t.method}, identities: map[string]bool{}}
			fa.verbs[t.method] = va
		}
		va.stat.Attempts++
		if t.identity != "" {
			va.identities[t.identity] = true
		}
		if isSuccess(t.status) {
			va.stat.Successes++
		}
		if isRefusal(t.status) {
			va.stat.Refusals++
		}
		// An unlabelled write cannot be attributed
		// cross-identity: it may be the owner's own.
		cross := false
		if t.identity != "" {
			for other := range objectIdentities[t.object] {
				if other != t.identity {
					cross = true
					break
				}
			}
		}
		if !cross {
			continue
		}
		fa.family.CrossWrites++
		va.stat.CrossAttempts++
		if isSuccess(t.status) {
			fa.family.CrossWriteSuccesses++
			va.stat.CrossSuccesses++
			if crossWriters[t.object] == nil {
				crossWriters[t.object] = map[string]bool{}
			}
			crossWriters[t.object][t.identity] = true
		}
		if isRefusal(t.status) {
			fa.family.CrossWriteRefusals++
			va.stat.CrossRefusals++
		}
	}
	out := []Family{}
	for _, familyKey := range order {
		fa := families[familyKey]
		f := fa.family
		f.Objects = len(fa.objects)
		f.Identities = displayKeys(fa.identities)
		for _, verb := range verbPriority {
			if va, ok := fa.verbs[verb]; ok {
				va.stat.Identities = displayKeys(va.identities)
				f.Verbs = append(f.Verbs, va.stat)
			}
		}
		switch {
		case f.CrossWriteSuccesses > 0:
			f.Verdict = VerdictCrossWriteSucceeded
		case f.CrossWrites > 0 && f.CrossWriteRefusals == f.CrossWrites:
			f.Verdict = VerdictCrossWriteRefused
		case f.CrossWrites > 0:
			f.Verdict = VerdictCrossWriteInconclusive
		case f.Writes > 0:
			f.Verdict = VerdictOwnOnly
		default:
			f.Verdict = VerdictUnexercised
		}
		out = append(out, f)
	}
	severity := map[string]int{
		VerdictCrossWriteSucceeded:    0,
		VerdictCrossWriteInconclusive: 1,
		VerdictCrossWriteRefused:      2,
		VerdictOwnOnly:                3,
		VerdictUnexercised:            4,
	}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Collection < out[j].Collection
	})
	return out
}

func displayKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, displayLabel(k))
	}
	sort.Strings(out)
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
