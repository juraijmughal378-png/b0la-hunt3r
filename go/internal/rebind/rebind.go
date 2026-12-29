// Package rebind is the object-rebinding inventory over
// recorded traffic: the extra-session build of 2026-12-09,
// from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261209.md).
//
// A write route can authorise the object named in its path
// and still accept a foreign-key reference in the query or
// body after checking only that the referenced object exists.
// That lets one account attach another account's project,
// parent, owner or workspace to its own object — or move its
// object into the other account. The path-object check passes;
// the binding is the hole.
//
// This module inventories named reference fields sent by
// state-changing requests (POST/PUT/PATCH/DELETE). A field is
// a reference when its normalised name ends in "id" but is not
// the bare object id, or when it names an owner/parent-style
// binding. Only strong identifier values are tracked — UUIDs,
// 24-hex ObjectIds, strings of at least 8 characters, and
// numbers of at least 4 digits — so catalogue row numbers do
// not flood the report. Values are counted, never printed.
//
// Provenance comes from earlier 2xx responses in recording
// order. A binding is cross-identity when the value was
// disclosed to another identity and never to the caller before
// use. It is unknown-provenance when no earlier response
// disclosed it to anyone. Bindings the caller had already
// been disclosed are omitted: they are the ordinary shape.
//
// Verdicts per (method, template, field, location, source,
// caller):
//   - rebind_cross_identity_served / _inconclusive / _refused
//   - rebind_unknown_provenance_served / _inconclusive /
//     _refused
//
// A flag is a signal, not a finding — the standing rule of
// every inventory module. Shared projects and legitimate
// collaborators look identical in recordings; the Week 3
// replay engine and Week 4 oracle decide whether the binding
// crossed a real ownership boundary.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package rebind

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	bareUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^-?\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictCrossServed       = "rebind_cross_identity_served"
	VerdictCrossInconclusive = "rebind_cross_identity_inconclusive"
	VerdictUnknownServed     = "rebind_unknown_provenance_served"
	VerdictUnknownInconc     = "rebind_unknown_provenance_inconclusive"
	VerdictCrossRefused      = "rebind_cross_identity_refused"
	VerdictUnknownRefused    = "rebind_unknown_provenance_refused"
)

// Locations a reference field was found.
const (
	LocationQuery = "query"
	LocationBody  = "body"
)

var stateChanging = map[string]bool{
	"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// deniedNames are normalised names that must never be treated
// as object references: credentials and session material.
// credentialParts mark a name as credential/session material
// wherever they sit in a compound (x_session_id,
// refresh_token_id), never an object reference.
var credentialParts = []string{
	"session", "token", "csrf", "password", "passwd", "secret",
	"apikey", "accesskey", "privatekey", "credential",
	"bearer", "jwt", "cookie", "otp", "totp", "passcode",
	"passphrase", "mnemonic",
}

// nonIDWords end in the letters "id" without naming an
// identifier (valid, paid, grid, android).
var nonIDWords = map[string]bool{
	"valid": true, "invalid": true, "paid": true, "prepaid": true,
	"overpaid": true, "grid": true, "android": true, "hybrid": true,
	"rapid": true, "fluid": true, "liquid": true, "solid": true,
	"candid": true, "florid": true, "placid": true, "limpid": true,
	"turbid": true, "morbid": true, "sordid": true,
}

// envelopeNames wrap the caller's own object; a bare id under
// one is not a foreign-key binding.
var envelopeNames = map[string]bool{
	"data": true, "result": true, "results": true, "item": true,
	"items": true, "object": true, "payload": true, "response": true,
	"record": true, "entity": true, "value": true,
}

// bindingNames are owner/parent-style fields that can rebind
// an object even when the name does not end in "id".
var bindingNames = map[string]bool{
	"owner": true, "parent": true, "assignee": true,
	"workspace": true, "organisation": true,
	"organization": true, "tenant": true,
	"assignedto": true, "createdby": true, "ownedby": true,
	"managedby": true,
	// Bare container/actor names (2026-12-29 lane K):
	// team/group/project/account/customer/author/member
	// rebind an object exactly like owner/parent when
	// they carry a strong identifier.
	"team": true, "group": true, "project": true,
	"account": true, "customer": true, "author": true,
	"creator": true, "member": true, "folder": true,
	"category": true, "editor": true, "manager": true,
	"company": true, "client": true,
}

// homoglyphs folds lookalike letters to the Latin letter
// they imitate, so a field name cannot hide a reference
// (or credential) shape behind a swapped code point.
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
	'у': 'y', 'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I',
	'Ѕ': 'S',
	'ο': 'o', 'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'ρ': 'p', 'τ': 't', 'χ': 'x', 'ω': 'w', 'υ': 'u',
}

// foldRune folds one rune for name matching/display:
// format characters drop out, fullwidth ASCII and
// homoglyph letters fold to the ASCII they imitate.
func foldRune(r rune) rune {
	if unicode.Is(unicode.Cf, r) {
		return -1
	}
	if r >= 0xFF01 && r <= 0xFF5E {
		r -= 0xFEE0
	}
	if h, ok := homoglyphs[r]; ok {
		return h
	}
	return reviewFoldRune(r)
}

func normalise(name string) string {
	var b strings.Builder
	for _, r := range name {
		r = foldRune(r)
		if r < 0 || r == '_' || r == '-' {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// nameSegments splits a field name into folded lowercase
// word segments (snake/kebab parts and camelCase humps).
func nameSegments(field string) []string {
	segs := []string{}
	var cur strings.Builder
	var prev rune
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, cur.String())
			cur.Reset()
		}
	}
	for _, r := range field {
		folded := foldRune(r)
		if folded < 0 {
			continue
		}
		if !unicode.IsLetter(folded) && !unicode.IsDigit(folded) {
			flush()
			prev = 0
			continue
		}
		if cur.Len() > 0 && unicode.IsUpper(folded) &&
			(unicode.IsLower(prev) || unicode.IsDigit(prev)) {
			flush()
		}
		cur.WriteRune(unicode.ToLower(folded))
		prev = folded
	}
	flush()
	return segs
}

// fieldBase strips bracket suffixes: project_id[] and
// project_ids[0] name project_id/project_ids; project[id]
// names a nested id under project and is handled by
// isReferenceField via the bracket content.
func fieldBase(field string) (base, bracket string) {
	if i := strings.Index(field, "["); i >= 0 {
		rest := field[i+1:]
		if j := strings.Index(rest, "]"); j >= 0 {
			return field[:i], rest[:j]
		}
		return field[:i], rest
	}
	return field, ""
}

// isCredentialName reports whether a field name names
// credential/session material. The check is segment-aware:
// a credential word must be a whole segment (x_session_id,
// refresh_token_id), an adjacent pair (api_key_id), or the
// whole name (sessionid) — a substring inside an ordinary
// word (footprint_id, secretary_id) is not credential
// material.
func isCredentialName(field string) bool {
	segs := nameSegments(field)
	trimID := func(s string) string {
		for _, suffix := range []string{"ids", "id"} {
			if len(s) > len(suffix) && strings.HasSuffix(s, suffix) {
				return s[:len(s)-len(suffix)]
			}
		}
		return s
	}
	isPart := func(s string) bool {
		for _, part := range credentialParts {
			if s == part {
				return true
			}
		}
		return false
	}
	for i, seg := range segs {
		if isPart(seg) || isPart(trimID(seg)) {
			return true
		}
		if i+1 < len(segs) {
			pair := seg + segs[i+1]
			if isPart(pair) || isPart(trimID(pair)) {
				return true
			}
		}
	}
	joined := strings.Join(segs, "")
	return isPart(joined) || isPart(trimID(joined))
}

func isIDLike(field string) bool {
	base, _ := fieldBase(field)
	n := normalise(base)
	if nonIDWords[n] || isCredentialName(base) {
		return false
	}
	return n == "id" || n == "uuid" || n == "guid" ||
		strings.HasSuffix(n, "id") || strings.HasSuffix(n, "ids")
}

func isReferenceField(field string) bool {
	base, bracket := fieldBase(field)
	n := normalise(base)
	if nonIDWords[n] || isCredentialName(base) {
		return false
	}
	if b := normalise(bracket); (b == "id" || b == "uuid" || b == "guid") &&
		n != "" && !envelopeNames[n] {
		return true // project[id]
	}
	if n == "id" || n == "uuid" || n == "guid" {
		return false
	}
	return strings.HasSuffix(n, "id") || strings.HasSuffix(n, "ids") || bindingNames[n]
}

// canonicalField folds bracket spellings of one reference
// field together: project[id] is project_id, project_id[]
// and project_id[0] are project_id.
func canonicalField(field string) string {
	base, bracket := fieldBase(field)
	if !strings.Contains(field, "[") {
		return field
	}
	switch normalise(bracket) {
	case "id", "uuid", "guid":
		return base + "_id"
	case "":
		return base
	}
	if numericRe.MatchString(bracket) {
		return base
	}
	return field
}

// isDisclosureField accepts every shape that could later be
// bound (reference fields, including flat owner/workspace
// names) plus bare id/uuid/guid, so provenance is symmetric
// with binding.
func isDisclosureField(field string) bool {
	return isIDLike(field) || isReferenceField(field)
}

// canonicalValue folds spellings of one identifier together:
// surrounding space, UUID/ObjectId hex case and leading-zero
// integers are the same value disclosed and later bound.
func canonicalValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= len("urn:uuid:") &&
		strings.EqualFold(v[:len("urn:uuid:")], "urn:uuid:") {
		v = v[len("urn:uuid:"):]
	}
	if len(v) >= 2 && v[0] == '{' && v[len(v)-1] == '}' {
		v = v[1 : len(v)-1]
	}
	if uuidRe.MatchString(v) || objectIDRe.MatchString(v) {
		return strings.ToLower(v)
	}
	if bareUUIDRe.MatchString(v) {
		// The bare 32-hex spelling of a UUID is the same
		// identifier as the hyphenated spelling.
		s := strings.ToLower(v)
		return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" +
			s[16:20] + "-" + s[20:]
	}
	sign, digits := "", v
	if strings.HasPrefix(digits, "+") {
		digits = digits[1:]
	} else if strings.HasPrefix(digits, "-") {
		sign, digits = "-", digits[1:]
	}
	if digits != "" && numericRe.MatchString(digits) {
		digits = strings.TrimLeft(digits, "0")
		if digits == "" {
			return "0"
		}
		return sign + digits
	}
	return v
}

func strongValue(v string) bool {
	v = canonicalValue(v)
	if uuidRe.MatchString(v) || objectIDRe.MatchString(v) {
		return true
	}
	if numericRe.MatchString(v) {
		return len(strings.TrimPrefix(v, "-")) >= 4
	}
	return utf8.RuneCountInString(v) >= 8
}

func scalarString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case json.Number:
		s := t.String()
		if strings.ContainsAny(s, "eE") {
			return "", false
		}
		if i := strings.Index(s, "."); i >= 0 {
			// 123456.0 is the integer 123456; 1.5 is not an id.
			if strings.Trim(s[i+1:], "0") != "" {
				return "", false
			}
			s = s[:i]
		}
		return s, true
	}
	return "", false
}

// duplicateJSONObject is a JSON object preserving every
// key copy in document order: stacks disagree on
// first-vs-last duplicate keys, so a last-wins parse
// hides the copy a first-wins stack reads
// (2026-12-29 lane AF second pass).
type duplicateJSONObject struct {
	keys   []string
	values []any
}

func parseDuplicateJSON(body string) (any, bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	v, ok := parseDuplicateJSONValue(dec, 0)
	if !ok {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, true
}

func parseDuplicateJSONValue(dec *json.Decoder, depth int) (any, bool) {
	if depth > 1000 {
		return nil, false
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, true
	}
	switch delim {
	case '{':
		obj := &duplicateJSONObject{}
		for dec.More() {
			kt, err := dec.Token()
			key, isKey := kt.(string)
			if err != nil || !isKey {
				return nil, false
			}
			val, ok := parseDuplicateJSONValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			obj.keys = append(obj.keys, key)
			obj.values = append(obj.values, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return obj, true
	case '[':
		arr := []any{}
		for dec.More() {
			val, ok := parseDuplicateJSONValue(dec, depth+1)
			if !ok {
				return nil, false
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return arr, true
	}
	return nil, false
}

// collectFields walks parsed JSON and appends strong scalar
// values for fields accepted by include. Arrays of references
// are collected element by element.
func collectFields(v any, include func(string) bool, out map[string][]string) {
	collectFieldsUnder(v, "", include, out)
}

func collectFieldsUnder(v any, parent string, include func(string) bool, out map[string][]string) {
	switch t := v.(type) {
	case *duplicateJSONObject:
		for i, k := range t.keys {
			val := t.values[i]
			name := k
			// {"workspace":{"id":X}} binds workspace_id; a bare
			// id under an envelope (data/result) is the own object.
			if n := normalise(k); (n == "id" || n == "uuid" || n == "guid") && parent != "" &&
				!envelopeNames[normalise(parent)] && !isCredentialName(parent) {
				name = parent + "_id"
			}
			if include(name) {
				if s, ok := scalarString(val); ok && strongValue(s) {
					out[name] = append(out[name], canonicalValue(s))
				}
				if arr, ok := val.([]any); ok {
					for _, item := range arr {
						if s, ok := scalarString(item); ok && strongValue(s) {
							out[name] = append(out[name], canonicalValue(s))
						}
					}
				}
			}
			collectFieldsUnder(val, k, include, out)
		}
	case []any:
		for _, item := range t {
			collectFieldsUnder(item, parent, include, out)
		}
	}
}

// maxBodyScan bounds the body scanned per exchange, like
// the other inventory modules.
const maxBodyScan = 256 * 1024

func bodyFields(body string, include func(string) bool) map[string][]string {
	out := map[string][]string{}
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	body = strings.TrimPrefix(body, "\ufeff")
	if strings.TrimSpace(body) == "" {
		return out
	}
	if parsed, ok := parseDuplicateJSON(body); ok {
		collectFields(parsed, include, out)
		return out
	}
	// Form-encoded bodies carry the same binding shape. One
	// malformed pair must not discard the rest, and
	// semicolon separators carry the same pairs.
	values, _ := url.ParseQuery(strings.ReplaceAll(body, ";", "&"))
	for field, vals := range values {
		if !include(field) {
			continue
		}
		for _, v := range vals {
			if strongValue(v) {
				out[field] = append(out[field], canonicalValue(v))
			}
		}
	}
	return out
}

func opaqueIDSegment(seg string) bool {
	if len(seg) < 8 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// Percent-escaped host: keep the path only.
		rest := rawURL
		if i := strings.Index(rest, "://"); i >= 0 {
			rest = rest[i+3:]
			if j := strings.Index(rest, "/"); j >= 0 {
				rest = rest[j:]
			} else {
				rest = "/"
			}
		}
		if i := strings.IndexAny(rest, "?#"); i >= 0 {
			rest = rest[:i]
		}
		parsed = &url.URL{Path: rest}
	}
	parts := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, seg)
		if seg == "" {
			continue
		}
		if utf8.RuneCountInString(seg) > 128 {
			// An over-long segment is a value, not route
			// structure; never print it verbatim.
			parts = append(parts, "{redacted}")
			continue
		}
		if models.IsTokenPathSegment(seg) {
			parts = append(parts, "{redacted}")
		} else if uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg) || opaqueIDSegment(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(parts, "/")
}

type reference struct {
	field    string
	location string
	value    string
}

func referencesIn(ex models.Exchange) []reference {
	refs := []reference{}
	if parsed, err := url.Parse(ex.URL); err == nil {
		fields := make([]string, 0, len(parsed.Query()))
		for field := range parsed.Query() {
			fields = append(fields, field)
		}
		sort.Strings(fields)
		for _, field := range fields {
			if !isReferenceField(field) {
				continue
			}
			for _, v := range parsed.Query()[field] {
				if strongValue(v) {
					refs = append(refs, reference{canonicalField(field), LocationQuery, canonicalValue(v)})
				}
			}
		}
	}
	fields := bodyFields(ex.RequestBody, isReferenceField)
	names := make([]string, 0, len(fields))
	for field := range fields {
		names = append(names, field)
	}
	sort.Strings(names)
	for _, field := range names {
		for _, v := range fields[field] {
			refs = append(refs, reference{canonicalField(field), LocationBody, v})
		}
	}
	// The same reference repeated in one exchange (duplicate
	// query keys, duplicate array entries, spelling variants)
	// is one hit, not several.
	seen := map[string]bool{}
	deduped := refs[:0]
	for _, ref := range refs {
		key := ref.location + "\x00" + normalise(ref.field) + "\x00" + ref.value
		if seen[key] {
			continue
		}
		seen[key] = true
		deduped = append(deduped, ref)
	}
	return deduped
}

// Entry is one object-rebinding record. Identifier values are
// counted in DistinctValues, never listed.
type Entry struct {
	Method         string
	Template       string
	Field          string
	Location       string
	SourceIdentity string // "" for unknown provenance
	UsingIdentity  string
	Hits           int
	Served         int
	Refused        int
	DistinctValues int
	Verdict        string
}

// Detail explains the entry in one sentence.
func foldControls(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

func (e Entry) Detail() string {
	if e.UsingIdentity != "(unlabelled)" {
		e.UsingIdentity = reviewLabel(e.UsingIdentity)
	}
	if e.SourceIdentity != "(unlabelled)" && e.SourceIdentity != "" {
		e.SourceIdentity = reviewLabel(e.SourceIdentity)
	}
	e.Field = sanitizeField(foldControls(e.Field))
	e.Template = reviewScrubTemplate(foldControls(e.Template))
	e.Method = reviewMethod(e.Method)
	e.Hits = reviewClampNonNeg(e.Hits)
	e.Served = reviewClampNonNeg(e.Served)
	e.Refused = reviewClampNonNeg(e.Refused)
	if e.Served > e.Hits {
		e.Served = e.Hits
	}
	if e.Refused > e.Hits {
		e.Refused = e.Hits
	}
	e.DistinctValues = reviewClampNonNeg(e.DistinctValues)
	if e.SourceIdentity != "" && e.SourceIdentity != "(unlabelled)" &&
		e.UsingIdentity != "(unlabelled)" {
		return fmt.Sprintf("%s bound %s (%s) on %s %s to %d value(s) first disclosed to %s and never to the caller: %d hit(s), %d served, %d refused — a shared object looks identical, so ownership decides",
			e.UsingIdentity, e.Field, e.Location, e.Method, e.Template, e.DistinctValues, e.SourceIdentity, e.Hits, e.Served, e.Refused)
	}
	if e.SourceIdentity != "" && e.SourceIdentity != "(unlabelled)" {
		return fmt.Sprintf("%s bound %s (%s) on %s %s to %d value(s) first disclosed to %s; the caller is unlabelled, so provenance is unproven: %d hit(s), %d served, %d refused — ownership decides",
			e.UsingIdentity, e.Field, e.Location, e.Method, e.Template, e.DistinctValues, e.SourceIdentity, e.Hits, e.Served, e.Refused)
	}
	return fmt.Sprintf("%s bound %s (%s) on %s %s to %d value(s) with no disclosure provenance in the recordings: %d hit(s), %d served, %d refused — the reference may be legitimate, so ownership decides",
		e.UsingIdentity, e.Field, e.Location, e.Method, e.Template, e.DistinctValues, e.Hits, e.Served, e.Refused)
}

// Analyze inventories object-rebinding references in
// recording order.
func Analyze(exchanges []models.Exchange) []Entry {
	type disclosure struct {
		firstSource string
		seenBy      map[string]bool
	}
	disclosed := map[string]*disclosure{}
	type agg struct {
		entry  Entry
		values map[string]bool
	}
	entries := map[string]*agg{}

	for _, ex := range exchanges {
		method := effectiveMethod(ex, normalizeMethod(ex.Method))
		identity := normalizeLabel(ex.IdentityLabel)
		// An unlabelled party cannot be proven the same as
		// (or different from) any other party: it never
		// suppresses a binding as "own" and never proves
		// cross-identity on its own.
		displayIdentity := identity
		if displayIdentity == "" {
			displayIdentity = "(unlabelled)"
		}
		if stateChanging[method] {
			template := templateOf(ex.URL)
			for _, ref := range referencesIn(ex) {
				d, known := disclosed[originOf(ex.URL)+"\x00"+ref.value]
				if known && identity != "" && d.seenBy[identity] {
					continue
				}
				source := ""
				if known {
					source = d.firstSource
					if source == "" {
						source = "(unlabelled)"
					}
				}
				key := strings.Join([]string{originOf(ex.URL), method, template, normalise(ref.field), ref.location, source, displayIdentity}, "\x00")
				a, exists := entries[key]
				if !exists {
					a = &agg{
						entry: Entry{
							Method: method, Template: template, Field: sanitizeField(ref.field),
							Location: ref.location, SourceIdentity: source,
							UsingIdentity: displayIdentity,
						},
						values: map[string]bool{},
					}
					entries[key] = a
				}
				a.entry.Hits++
				a.values[ref.value] = true
				switch {
				case ex.Status >= 200 && ex.Status < 300:
					a.entry.Served++
				case ex.Status == 401 || ex.Status == 403 || ex.Status == 404:
					a.entry.Refused++
				}
			}
		}

		if ex.Status >= 200 && ex.Status < 300 {
			fields := bodyFields(ex.ResponseBody, isDisclosureField)
			names := make([]string, 0, len(fields))
			for field := range fields {
				names = append(names, field)
			}
			sort.Strings(names)
			for _, field := range names {
				for _, value := range fields[field] {
					d, exists := disclosed[originOf(ex.URL)+"\x00"+value]
					if !exists {
						d = &disclosure{firstSource: identity, seenBy: map[string]bool{}}
						disclosed[originOf(ex.URL)+"\x00"+value] = d
					}
					if identity != "" {
						d.seenBy[identity] = true
					}
				}
			}
		}
	}

	out := []Entry{}
	for _, a := range entries {
		entry := a.entry
		entry.DistinctValues = len(a.values)
		cross := entry.SourceIdentity != "" &&
			entry.SourceIdentity != "(unlabelled)" &&
			entry.UsingIdentity != "(unlabelled)"
		switch {
		case entry.Served > 0 && cross:
			entry.Verdict = VerdictCrossServed
		case entry.Served > 0:
			entry.Verdict = VerdictUnknownServed
		case entry.Refused == entry.Hits && cross:
			entry.Verdict = VerdictCrossRefused
		case entry.Refused == entry.Hits:
			entry.Verdict = VerdictUnknownRefused
		case cross:
			entry.Verdict = VerdictCrossInconclusive
		default:
			entry.Verdict = VerdictUnknownInconc
		}
		out = append(out, entry)
	}
	severity := map[string]int{
		VerdictCrossServed: 0, VerdictCrossInconclusive: 1,
		VerdictUnknownServed: 2, VerdictUnknownInconc: 3,
		VerdictCrossRefused: 4, VerdictUnknownRefused: 5,
	}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Field != out[j].Field {
			return out[i].Field < out[j].Field
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		if out[i].SourceIdentity != out[j].SourceIdentity {
			return out[i].SourceIdentity < out[j].SourceIdentity
		}
		return out[i].UsingIdentity < out[j].UsingIdentity
	})
	return out
}

// effectiveMethod resolves POST method tunnelling: a POST
// carrying _method/method_override PUT/PATCH/DELETE (query
// or body) is that route for grouping. Overrides to safe
// verbs are ignored by frameworks and stay POST.
func effectiveMethod(ex models.Exchange, method string) string {
	if method != "POST" {
		return method
	}
	override := ""
	if parsed, err := url.Parse(ex.URL); err == nil {
		for _, name := range []string{"_method", "method_override"} {
			if vals := parsed.Query()[name]; len(vals) > 0 {
				override = vals[0]
				break
			}
		}
	}
	if override == "" {
		override = overrideInBody(ex.RequestBody)
	}
	switch strings.ToUpper(strings.TrimSpace(override)) {
	case "PUT", "PATCH", "DELETE":
		return strings.ToUpper(strings.TrimSpace(override))
	}
	return method
}

func overrideInBody(body string) string {
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	body = strings.TrimPrefix(body, "\ufeff")
	if parsed, err := jsonx.Parse([]byte(body)); err == nil {
		if obj, ok := parsed.(*jsonx.Object); ok {
			for _, name := range []string{"_method", "method_override"} {
				if s, ok := obj.Values[name].(string); ok {
					return s
				}
			}
		}
		return ""
	}
	values, _ := url.ParseQuery(strings.ReplaceAll(body, ";", "&"))
	for _, name := range []string{"_method", "method_override"} {
		if vals := values[name]; len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

// normalizeLabel folds an identity label to its first
// field, dropping format characters and blanking
// controls, so padded spellings aggregate and a label
// cannot inject Detail lines. Case is preserved.
func normalizeLabel(label string) string { return reviewLabel(label) }

func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return foldRune(r)
	}, method)
	return strings.ToUpper(method)
}

// sanitizeField renders a field name for the inventory:
// control characters drop out and a token/opaque-shaped
// name (a secret used as a JSON key) folds instead of
// being printed verbatim.
func sanitizeField(field string) string {
	field = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return foldRune(r)
	}, field)
	if utf8.RuneCountInString(field) > 128 {
		return "{redacted}"
	}
	if reviewContainsSecret(field) {
		return "{redacted}"
	}
	if folded := models.FoldPathSegment(field); folded != field {
		return folded
	}
	// A token-shaped prefix glued to a suffix (…_id) folds too.
	for _, sep := range []string{"_id", "-id", "_ids"} {
		if strings.HasSuffix(strings.ToLower(field), sep) {
			prefix := field[:len(field)-len(sep)]
			if models.IsTokenPathSegment(prefix) ||
				models.FoldPathSegment(prefix) != prefix {
				return "{redacted}" + sep
			}
		}
	}
	return field
}

// originOf canonicalises scheme://host for provenance
// scoping only (never rendered): disclosure on one
// origin does not prove provenance on another.
func originOf(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return ""
	}
	// Ideographic/fullwidth/halfwidth dots are label
	// separators under UTS46 (2026-12-29 lane AX third
	// pass), so they name the same origin.
	host := strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".").
		Replace(parsed.Hostname())
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	scheme := strings.ToLower(parsed.Scheme)
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}
