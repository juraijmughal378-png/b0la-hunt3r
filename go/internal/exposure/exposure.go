// Package exposure is the excessive data exposure detector
// (OWASP API3:2023, read side) (Go port).
//
// The mass-assignment prober (massassign) covers the API3 write
// side — privileged properties stored on update. This module
// covers the read side: a response that returns fields the API
// never declares, or fields whose names mark them as credentials
// or secrets.
//
// The check is deterministic and passive: it runs offline over
// Recorder exports, diffing each 2xx JSON response against the
// operation's declared response schema in the OpenAPI spec (the
// same spec coverage inventories). No new requests are made, no
// value is ever stored or printed — findings name the field path
// only, so a leaked hash or token can never land in a report.
//
// Two finding kinds:
//
// - undeclared_field — the field is present in a response but
// absent from the operation's declared response schema. Only
// reported when the spec actually declares a schema for that
// operation and status; operations without a schema are reported
// as declared=nil (unknown, not clean).
// - sensitive_field — the field's name marks it as sensitive
// (password, token, pincode, … — see SensitiveNameTokens),
// whether or not the spec declares it. A declared sensitive field
// is "exposed by design"; an undeclared one is both kinds at once
// and is reported as two findings.
//
// Field names are matched on whole tokens (snake_case parts and
// camelCase humps), so author never trips the auth token and
// shipping never trips pin. Obfuscated spellings are normalised
// first (percent-encoding, fullwidth and homoglyph letters,
// zero-width characters), so they cannot slip past the matcher
// while lookalikes stay quiet.
//
// Findings never carry a secret or ID value: the stored URL is
// redacted (userinfo, query and fragment dropped, token- and
// ID-shaped path segments folded), identity and method labels
// are normalised so padded spellings aggregate into one finding
// instead of splitting it, and control characters are escaped
// so a hostile label or field name cannot inject report lines.
//
// Mirrors b0la_hunt3r/exposure.py.
package exposure

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

// SensitiveNameTokens are field-name tokens that mark a value as
// sensitive. Matched against whole tokens of a field name (split
// on _/- and camelCase humps), never as substrings — so "author"
// and "shipping" stay clean.
var SensitiveNameTokens = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true,
	"token": true, "apikey": true, "ssn": true, "cvv": true,
	"cvc": true, "pincode": true, "pin": true, "otp": true,
	"hash": true, "salt": true, "privatekey": true,
	"creditcard": true, "cardnumber": true, "iban": true,
	"authorization": true, "credential": true,
	"passphrase": true, "passcode": true, "sessionid": true,
	"accesskey": true, "totp": true, "seedphrase": true,
	"mnemonic": true,
}

// homoglyphs folds lookalike letters (Cyrillic and Greek
// capitals/small letters that render as Latin ones, plus common
// accented Latin letters) to the Latin letter they imitate, so
// a field name cannot hide a sensitive token behind a swapped
// code point. Only letters that imitate ASCII fold; a genuinely
// non-Latin name keeps its separators and stays unmatched.
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'χ': 'x',
	'κ': 'k', 'ι': 'i', 'ν': 'v', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M',
	'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a',
	'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ø': 'o',
	'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u',
	'ý': 'y', 'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
	'À': 'A', 'Á': 'A', 'Â': 'A', 'Ã': 'A', 'Ä': 'A', 'Å': 'A',
	'È': 'E', 'É': 'E', 'Ê': 'E', 'Ë': 'E',
	'Ì': 'I', 'Í': 'I', 'Î': 'I', 'Ï': 'I',
	'Ò': 'O', 'Ó': 'O', 'Ô': 'O', 'Õ': 'O', 'Ö': 'O', 'Ø': 'O',
	'Ù': 'U', 'Ú': 'U', 'Û': 'U', 'Ü': 'U',
	'Ý': 'Y', 'Ñ': 'N', 'Ç': 'C',
}

// normalizeFieldName undoes obfuscation spellings of a field
// name before tokenising: percent-encoding (bounded passes, so
// double encoding unwraps but a hostile name cannot loop),
// fullwidth ASCII, zero-width/format characters, and homoglyph
// letters. A literal percent that is not valid encoding stays.
func normalizeFieldName(name string) string {
	for pass := 0; pass < 3; pass++ {
		decoded, changed := percentDecodeOnce(name)
		name = decoded
		if !changed {
			break
		}
	}
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		switch {
		case r >= '！' && r <= '～': // fullwidth ASCII
			b.WriteRune(r - '！' + '!')
		case r == '　': // ideographic space
			b.WriteRune(' ')
		case r >= '\u200b' && r <= '\u200f' || r == '\ufeff' ||
			r == '\u00ad' || r == '\u2060' || r == '\u180e':
			// Zero-width / format characters join the
			// surrounding letters instead of splitting.
		default:
			if folded, ok := homoglyphs[r]; ok {
				r = folded
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

func percentDecodeOnce(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, ok1 := hexValue(s[i+1]); ok1 {
				if lo, ok2 := hexValue(s[i+2]); ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					changed = true
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String(), changed
}

func hexValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// FieldNameTokens splits a JSON field name into lowercase tokens.
//
// "apiKey" -> ["api", "key"]; "card_number" -> ["card", "number"];
// "pincode" -> ["pincode"]. The name is normalised first (see
// normalizeFieldName), so obfuscated spellings tokenise as the
// name they imitate.
func FieldNameTokens(name string) []string {
	return fieldNameTokens(name, false)
}

// fieldNameTokens is FieldNameTokens with an optional
// acronym-aware split: "OTPCode" -> ["otp", "code"] instead of
// the single blob ["otpcode"]. IsSensitiveName checks both
// tokenisations, because the acronym split alone would lose
// "PINcode" (["pi", "ncode"]) whose plain form is the sensitive
// token "pincode".
func fieldNameTokens(name string, acronym bool) []string {
	tokens := []string{}
	var current strings.Builder
	flush := func() {
		if current.Len() > 0 {
			tokens = append(tokens, strings.ToLower(current.String()))
			current.Reset()
		}
	}
	runes := []rune(normalizeFieldName(name))
	for i, r := range runes {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			current.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			// CamelCase hump: split before an uppercase letter
			// preceded by a lowercase letter or digit (Python:
			// (?<=[a-z0-9])(?=[A-Z])).
			split := false
			if i > 0 {
				prev := runes[i-1]
				if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' {
					split = true
				}
				// Acronym boundary: the last capital of a
				// run, followed by a lowercase letter,
				// starts the next word (OTP|Code).
				if acronym && prev >= 'A' && prev <= 'Z' &&
					i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z' {
					split = true
				}
			}
			if split {
				flush()
			}
			current.WriteRune(r)
		default:
			// Any other character is a separator.
			flush()
		}
	}
	flush()
	return tokens
}

// maxSensitiveTokenLen bounds the concatenation window in
// IsSensitiveName (the longest sensitive token,
// "authorization").
const maxSensitiveTokenLen = 13

// tokenForms returns the spellings a token is checked under:
// as-is, with a trailing digit suffix stripped ("password1"),
// and with a plural suffix stripped too ("passwords",
// "api_keys" -> "key"). Checking every level keeps "pass_word"
// matching at the plain level while the plural level catches
// the suffixed spellings; no level ever matches a substring,
// so "passage" and "tokenizer" stay quiet.
func tokenForms(tokens []string) [][]string {
	levels := make([][]string, 3)
	for level := range levels {
		levels[level] = make([]string, len(tokens))
		for i, tok := range tokens {
			form := tok
			if level >= 1 {
				form = strings.TrimRight(form, "0123456789")
			}
			if level >= 2 {
				if strings.HasSuffix(form, "es") && len(form) > 2 {
					form = form[:len(form)-2]
				} else if strings.HasSuffix(form, "s") && len(form) > 1 {
					form = form[:len(form)-1]
				}
			}
			levels[level][i] = form
		}
	}
	return levels
}

// IsSensitiveName reports whether a field name's tokens mark it
// as sensitive.
//
// "api" + "key" together count (api_key), as does a bare token;
// "author" and "shipping" do not match anything in the sensitive
// set. A sensitive word split into any number of pieces
// ("pass_wo_rd") counts via contiguous-token concatenation,
// bounded by the longest sensitive token so a huge name stays
// linear work.
func IsSensitiveName(name string) bool {
	for _, acronym := range []bool{false, true} {
		for _, tokens := range tokenForms(fieldNameTokens(name, acronym)) {
			for i, tok := range tokens {
				if SensitiveNameTokens[tok] {
					return true
				}
				joined := tok
				for j := i + 1; j < len(tokens) && len(joined) < maxSensitiveTokenLen; j++ {
					joined += tokens[j]
					if len(joined) > maxSensitiveTokenLen {
						break
					}
					if SensitiveNameTokens[joined] {
						return true
					}
				}
			}
		}
	}
	return false
}

// ResponseSchema returns the declared JSON response schema for
// one operation + status.
//
// It looks up the operation in the raw spec (SpecOperations drops
// the response bodies), trying the exact status, then "2xx", then
// "default". Spellings other waves already treat as valid spec
// resolve too: padded or upper-case status keys (" 201 ", "2XX"),
// a padded/upper-case method key, and JSON media types with a
// vendor prefix or parameters ("application/vnd.api+json;
// charset=utf-8"), with application/json preferred and every
// tie broken by sorted key so map order never leaks. It returns
// nil when the operation or the response declares no JSON
// schema — the caller then treats declared-ness as unknown, not
// clean.
func ResponseSchema(spec map[string]any, operation models.Operation, status int) map[string]any {
	paths, _ := spec["paths"].(map[string]any)
	item, _ := paths[operation.Path].(map[string]any)
	details := operationDetails(item, operation.Method)
	if details == nil {
		return nil
	}
	responses, _ := details["responses"].(map[string]any)
	exact := strconv.Itoa(status)
	groups := []func(string) bool{
		func(key string) bool { return strings.TrimSpace(key) == exact },
		func(key string) bool { return strings.EqualFold(strings.TrimSpace(key), "2xx") },
		func(key string) bool { return strings.EqualFold(strings.TrimSpace(key), "default") },
	}
	for _, match := range groups {
		for _, key := range sortedKeys(responses) {
			if !match(key) {
				continue
			}
			if schema := jsonContentSchema(responses[key]); schema != nil {
				return schema
			}
		}
	}
	return nil
}

// operationDetails finds an operation's spec node, tolerating
// method case and padding on both the spec key and the lookup.
func operationDetails(item map[string]any, method string) map[string]any {
	want := strings.ToLower(strings.TrimSpace(method))
	keys := sortedKeys(item)
	// The canonical lowercase key wins over a padded or
	// upper-case duplicate.
	for _, key := range keys {
		if key == want {
			details, _ := item[key].(map[string]any)
			return details
		}
	}
	for _, key := range keys {
		if strings.ToLower(strings.TrimSpace(key)) == want {
			details, _ := item[key].(map[string]any)
			return details
		}
	}
	return nil
}

// jsonContentSchema picks the JSON schema from a response node:
// application/json first, then any +json vendor type, ignoring
// case and media parameters, deterministically.
func jsonContentSchema(response any) map[string]any {
	entry, _ := response.(map[string]any)
	content, _ := entry["content"].(map[string]any)
	var fallback, wildcard map[string]any
	for _, key := range sortedKeys(content) {
		media := strings.ToLower(strings.TrimSpace(strings.Split(key, ";")[0]))
		isJSON := media == "application/json" || strings.HasSuffix(media, "+json")
		isWildcard := media == "*/*" || media == "application/*"
		if !isJSON && !isWildcard {
			continue
		}
		mediaMap, _ := content[key].(map[string]any)
		schema, _ := mediaMap["schema"].(map[string]any)
		if schema == nil {
			continue
		}
		if media == "application/json" {
			return schema
		}
		if isJSON && fallback == nil {
			fallback = schema
		}
		if isWildcard && wildcard == nil {
			wildcard = schema
		}
	}
	if fallback != nil {
		return fallback
	}
	return wildcard
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// localRefName returns the component name of a local $ref
// (#/components/schemas/<Name>), if the schema is one.
func localRefName(schema map[string]any) (string, bool) {
	ref, _ := schema["$ref"].(string)
	if !strings.HasPrefix(ref, "#/components/schemas/") {
		return "", false
	}
	return ref[strings.LastIndex(ref, "/")+1:], true
}

// resolve follows local $refs (#/components/schemas/<Name>) with a
// cycle guard; anything else is returned as-is. Iterative, so a
// long ref chain cannot grow the stack.
func resolve(schema map[string]any, components map[string]any, seen map[string]bool) map[string]any {
	for {
		name, ok := localRefName(schema)
		if !ok {
			return schema
		}
		if seen[name] {
			return map[string]any{}
		}
		target, _ := components[name].(map[string]any)
		if target == nil {
			return map[string]any{}
		}
		seen[name] = true
		schema = target
	}
}

// FieldPair is one (containing-path, field name) pair.
type FieldPair struct {
	Path string
	Name string
}

// Bounds for DeclaredFieldPairs: a recursive component schema
// (a User whose friend is a User) expands a few levels — enough
// for the nesting real responses carry — then stops instead of
// recursing forever, and total work is capped so a diamond of
// allOf $refs cannot blow up exponentially. Traversal order is
// sorted, so hitting a cap is deterministic.
const (
	maxSchemaDepth    = 256
	maxSchemaSteps    = 100000
	maxRefExpansions  = 3
	maxResponseDepth  = 1000
	wildcardField     = "*"
	deepWildcardField = "**"
)

// DeclaredFieldPairs returns every (containing-path, field name)
// the schema declares.
//
// Paths mirror the response JSON: "" for the root object, "user"
// for fields of a nested user object, "[*]" for fields of array
// elements. allOf merges, oneOf / anyOf union — a field declared
// by any branch counts as declared, because the server may
// legitimately return it.
//
// An explicit additionalProperties declares extra fields: true
// adds the wildcard pairs (path, "*") and (path, "**") (any
// field, at any depth below path), and a schema adds (path, "*")
// plus that schema's fields under path+".*" — the scan's
// declared check interprets the wildcards. additionalProperties:
// false, or its absence beside properties, keeps the strict
// reading. An array schema with no items constraint likewise
// declares its elements unconstrained.
func DeclaredFieldPairs(schema map[string]any, components map[string]any) map[FieldPair]bool {
	pairs := make(map[FieldPair]bool)
	type visit struct {
		node uintptr
		path string
		refs string
	}
	visited := make(map[visit]bool)
	steps := 0
	var walk func(node map[string]any, path string, refStack []string, ancestors map[uintptr]bool, depth int)
	walk = func(node map[string]any, path string, refStack []string, ancestors map[uintptr]bool, depth int) {
		if depth > maxSchemaDepth || steps >= maxSchemaSteps {
			return
		}
		steps++
		// Bound recursive $refs by ancestor count: the same
		// component may nest a few levels, never forever.
		_, wasRef := localRefName(node)
		if name, ok := localRefName(node); ok {
			count := 0
			for _, seen := range refStack {
				if seen == name {
					count++
				}
			}
			if count >= maxRefExpansions {
				return
			}
			refStack = append(append([]string{}, refStack...), name)
		}
		node = resolve(node, components, make(map[string]bool))
		if node == nil {
			return
		}
		ptr := reflect.ValueOf(node).Pointer()
		key := visit{ptr, path, strings.Join(refStack, "\x00")}
		if visited[key] {
			// The same schema at the same path under the
			// same ref chain (an allOf diamond) adds
			// nothing the first visit did not.
			return
		}
		visited[key] = true
		if !wasRef && ancestors[ptr] {
			// An inline schema containing itself (only
			// possible built programmatically) stops here;
			// $ref recursion is bounded above instead, so
			// a friend-of-friend still expands.
			return
		}
		ancestors[ptr] = true
		defer delete(ancestors, ptr)

		for _, key := range []string{"allOf", "oneOf", "anyOf"} {
			branches, _ := node[key].([]any)
			for _, branch := range branches {
				if branchMap, ok := branch.(map[string]any); ok {
					walk(branchMap, path, refStack, ancestors, depth+1)
				}
			}
		}
		if node["type"] == "array" {
			child := "[*]"
			if path != "" {
				child = path + "[*]"
			}
			switch items := node["items"].(type) {
			case map[string]any:
				walk(items, child, refStack, ancestors, depth+1)
			case bool:
				if items {
					pairs[FieldPair{child, wildcardField}] = true
					pairs[FieldPair{child, deepWildcardField}] = true
				}
			case nil:
				// No items constraint: elements are
				// unconstrained by the spec.
				pairs[FieldPair{child, wildcardField}] = true
				pairs[FieldPair{child, deepWildcardField}] = true
			}
			return
		}
		properties, _ := node["properties"].(map[string]any)
		for _, name := range sortedKeys(properties) {
			pairs[FieldPair{path, name}] = true
			child := name
			if path != "" {
				child = path + "." + name
			}
			switch sub := properties[name].(type) {
			case map[string]any:
				walk(sub, child, refStack, ancestors, depth+1)
			case bool:
				// A boolean true schema (OpenAPI 3.1)
				// declares anything below the field.
				if sub {
					pairs[FieldPair{child, deepWildcardField}] = true
				}
			}
		}
		switch additional := node["additionalProperties"].(type) {
		case bool:
			if additional {
				pairs[FieldPair{path, wildcardField}] = true
				pairs[FieldPair{path, deepWildcardField}] = true
			}
		case map[string]any:
			pairs[FieldPair{path, wildcardField}] = true
			child := wildcardField
			if path != "" {
				child = path + "." + wildcardField
			}
			walk(additional, child, refStack, ancestors, depth+1)
		}
	}
	walk(schema, "", nil, make(map[uintptr]bool), 0)
	return pairs
}

// declaredChecker answers declared-ness against DeclaredFieldPairs,
// interpreting the additionalProperties wildcards.
type declaredChecker struct {
	pairs     map[FieldPair]bool
	deepBases []string
}

func newDeclaredChecker(pairs map[FieldPair]bool) *declaredChecker {
	checker := &declaredChecker{pairs: pairs}
	for pair := range pairs {
		if pair.Name == deepWildcardField {
			checker.deepBases = append(checker.deepBases, pair.Path)
		}
	}
	sort.Strings(checker.deepBases)
	return checker
}

func (c *declaredChecker) declared(pair FieldPair) bool {
	if c.pairs[pair] || c.pairs[FieldPair{pair.Path, wildcardField}] {
		return true
	}
	for _, base := range c.deepBases {
		if base == "" || pair.Path == base ||
			strings.HasPrefix(pair.Path, base+".") ||
			strings.HasPrefix(pair.Path, base+"[") {
			return true
		}
	}
	// Fields under an arbitrary additionalProperties key are
	// declared under a "*" path segment: meta.email matches
	// the declared (*, email). Try replacing path segments
	// with "*", all subsets for shallow paths.
	if pair.Path == "" {
		return false
	}
	segments := strings.Split(pair.Path, ".")
	if len(segments) > 8 {
		for i := range segments {
			variant := append([]string{}, segments...)
			variant[i] = wildcardField
			if c.pairs[FieldPair{strings.Join(variant, "."), pair.Name}] {
				return true
			}
		}
		return false
	}
	for mask := 1; mask < 1<<len(segments); mask++ {
		variant := append([]string{}, segments...)
		for i := range segments {
			if mask&(1<<i) != 0 {
				variant[i] = wildcardField
			}
		}
		if c.pairs[FieldPair{strings.Join(variant, "."), pair.Name}] {
			return true
		}
	}
	return false
}

// ResponseFieldPairs returns every (containing-path, field name)
// in a parsed JSON body, in document order. Paths mirror
// DeclaredFieldPairs. Nesting past maxResponseDepth (the JSON
// parser's own cap) is not walked, so a cyclic object built
// programmatically terminates instead of recursing forever.
func ResponseFieldPairs(body any) []FieldPair {
	pairs := []FieldPair{}
	responseFieldPairsEach(body, func(pair FieldPair, _ string) {
		pairs = append(pairs, pair)
	})
	return pairs
}

// redactFieldComponent renders one JSON key safe to store on
// a finding. A dynamic key is data, not a field name — a map
// keyed by session token, email or SSN would otherwise print
// the secret verbatim in the field path. Token- and
// email-shaped keys fold to "{redacted}", ID- and SSN-shaped
// keys to "{id}"; ordinary field names pass through.
func redactFieldComponent(name string) string {
	if isIDSegment(name) || isSSNSegment(name) {
		return "{id}"
	}
	return models.FoldPathSegment(name)
}

// isSSNSegment reports the 3-2-4 digit SSN shape.
func isSSNSegment(segment string) bool {
	if len(segment) != 11 || segment[3] != '-' || segment[6] != '-' {
		return false
	}
	for i := 0; i < len(segment); i++ {
		if i == 3 || i == 6 {
			continue
		}
		if segment[i] < '0' || segment[i] > '9' {
			return false
		}
	}
	return true
}

// responseFieldPairsEach streams ResponseFieldPairs without
// materialising the slice, so the scan can deduplicate per
// exchange as it goes. The second argument is the display
// field path: the raw path with every key passed through
// redactFieldComponent, so findings never carry a dynamic
// key's secret value. Matching always uses the raw pair.
func responseFieldPairsEach(body any, fn func(FieldPair, string)) {
	var walk func(node any, path, display string, depth int)
	walk = func(node any, path, display string, depth int) {
		if depth > maxResponseDepth {
			return
		}
		switch v := node.(type) {
		case *jsonx.Object:
			for _, name := range v.Keys {
				child := name
				if path != "" {
					child = path + "." + name
				}
				childDisplay := redactFieldComponent(name)
				if display != "" {
					childDisplay = display + "." + childDisplay
				}
				fn(FieldPair{path, name}, childDisplay)
				walk(v.Values[name], child, childDisplay, depth+1)
			}
		case []any:
			child := "[*]"
			if path != "" {
				child = path + "[*]"
			}
			childDisplay := "[*]"
			if display != "" {
				childDisplay = display + "[*]"
			}
			for _, item := range v {
				walk(item, child, childDisplay, depth+1)
			}
		}
	}
	walk(body, "", "", 0)
}

// ExposureReport is the outcome of scanning a set of exchanges.
//
// Findings are deduplicated by (operation, field path, kind);
// Identities on a finding lists every identity whose traffic
// showed the field, and Occurrences counts the exchanges. Scanned
// counts 2xx JSON responses examined; SkippedNonJSON /
// SkippedNon2xx count the exchanges the scan could not judge,
// and OperationsWithoutSchema names the (method, path) pairs whose
// responses the spec does not describe at all.
type ExposureReport struct {
	Findings                []models.ExposureFinding
	Scanned                 int
	SkippedNonJSON          int
	SkippedNon2xx           int
	OperationsWithoutSchema []string
}

// normalizeMethod canonicalises a recorded method so padded or
// control-split spellings (" get ", "GE\nT") aggregate with the
// plain form instead of splitting findings or missing the spec
// operation.
func normalizeMethod(method string) string {
	cleaned := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(strings.TrimSpace(cleaned))
}

// normalizeIdentity canonicalises an identity label the same
// way: padding and internal whitespace runs (including line
// breaks, which would otherwise inject report lines) collapse,
// so " alice " and "alice" are one identity.
func normalizeIdentity(label string) string {
	return strings.Join(strings.Fields(label), " ")
}

// normalizeURL canonicalises a recorded URL for operation
// matching: surrounding padding and embedded tab/CR/LF (which
// browsers strip) go, and backslashes become slashes, so
// http:\\host\api\users matches the same operation as the
// plain spelling. Host spelling, trailing dots and default vs
// non-default ports never affect matching, which is by path.
func normalizeURL(raw string) string {
	raw = wsStripReplacer.Replace(raw)
	return strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
}

// escapeControls renders control characters in a field path or
// operation label as visible escapes, so a hostile JSON key or
// spec path cannot inject extra report lines.
func escapeControls(s string) string {
	if !strings.ContainsAny(s, "\\\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x7f") {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// redactFindingURL renders a recorded URL safe to store on a
// finding: models.RedactURL drops userinfo, query and fragment
// and folds token-shaped segments, and ID-shaped segments
// (numeric, UUID, long hex) fold to "{id}" on top, so neither a
// secret nor an object ID riding in the URL lands in a report.
func redactFindingURL(raw string) string {
	redacted := models.RedactURL(normalizeURL(raw))
	prefix, path := "", redacted
	if i := strings.Index(redacted, "://"); i >= 0 {
		if j := strings.Index(redacted[i+3:], "/"); j >= 0 {
			prefix, path = redacted[:i+3+j], redacted[i+3+j:]
		} else {
			return redacted
		}
	}
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if isIDSegment(segment) {
			segments[i] = "{id}"
		}
	}
	return prefix + strings.Join(segments, "/")
}

func isIDSegment(segment string) bool {
	if segment == "" {
		return false
	}
	digits, hex := true, true
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if c < '0' || c > '9' {
			digits = false
		}
		if _, ok := hexValue(c); !ok {
			hex = false
		}
	}
	if digits {
		return true
	}
	if hex && len(segment) >= 16 {
		return true
	}
	// UUID shape: 8-4-4-4-12 hex groups.
	if len(segment) == 36 {
		for i := 0; i < len(segment); i++ {
			switch i {
			case 8, 13, 18, 23:
				if segment[i] != '-' {
					return false
				}
			default:
				if _, ok := hexValue(segment[i]); !ok {
					return false
				}
			}
		}
		return true
	}
	return false
}

// ScanExchanges scans recorded exchanges for excessive data
// exposure.
//
// With a spec, undeclared fields are flagged wherever the spec
// declares a response schema, and the sensitive-name scan runs
// everywhere. Without a spec (spec is nil) only the
// sensitive-name scan runs and every finding has Declared nil.
//
// Output is deterministic under input reordering: findings are
// sorted, identities sorted, the representative
// identity/method/URL is the lexicographically smallest seen,
// and a declared flag merged across status schemas keeps the
// most alarming value (undeclared over unknown over declared).
func ScanExchanges(exchanges []models.Exchange, spec map[string]any) ExposureReport {
	var operations []models.Operation
	if spec != nil {
		operations = coverage.SpecOperations(spec)
	}
	components := map[string]any{}
	if spec != nil {
		if comps, ok := spec["components"].(map[string]any); ok {
			if schemas, ok := comps["schemas"].(map[string]any); ok {
				components = schemas
			}
		}
	}
	report := ExposureReport{
		Findings:                []models.ExposureFinding{},
		OperationsWithoutSchema: []string{},
	}
	dedup := make(map[[3]string]*models.ExposureFinding)
	noSchema := make(map[string]bool)
	// Declared checkers are cached per operation+status: the
	// spec is fixed for the scan, so a huge recording of one
	// operation walks its schema once.
	checkers := make(map[string]*declaredChecker)

	for _, exchange := range exchanges {
		if exchange.Status < 200 || exchange.Status >= 300 {
			report.SkippedNon2xx++
			continue
		}
		body, err := jsonx.Parse([]byte(exchange.ResponseBody))
		if err != nil {
			report.SkippedNonJSON++
			continue
		}
		report.Scanned++

		// Normalise once: padded method/identity/URL
		// spellings aggregate with the plain forms.
		exchange.Method = normalizeMethod(exchange.Method)
		exchange.IdentityLabel = normalizeIdentity(exchange.IdentityLabel)

		var operation *models.Operation
		if len(operations) > 0 {
			operation = coverage.OperationForURL(operations, exchange.Method, normalizeURL(exchange.URL))
		}
		opLabel := "unknown"
		if operation != nil {
			opLabel = operation.Method + " " + operation.Path
		}
		var declared *declaredChecker
		if spec != nil && operation != nil {
			cacheKey := opLabel + "\x00" + strconv.Itoa(exchange.Status)
			if cached, ok := checkers[cacheKey]; ok {
				declared = cached
			} else if schema := ResponseSchema(spec, *operation, exchange.Status); schema == nil {
				noSchema[escapeControls(opLabel)] = true
			} else {
				declared = newDeclaredChecker(DeclaredFieldPairs(schema, components))
				checkers[cacheKey] = declared
			}
		}

		// One occurrence per exchange per field, however
		// many array elements repeat it — and however many
		// distinct dynamic keys fold to the same display
		// path. The declared flag is part of the dedup key
		// so a folded pair cannot hide an undeclared twin.
		seen := make(map[[3]string]bool)
		responseFieldPairsEach(body, func(pair FieldPair, fieldPath string) {
			addOnce := func(kind string, declaredFlag *bool) {
				flag := "unknown"
				if declaredFlag != nil {
					flag = strconv.FormatBool(*declaredFlag)
				}
				key := [3]string{fieldPath, kind, flag}
				if seen[key] {
					return
				}
				seen[key] = true
				addFinding(dedup, exchange, opLabel, fieldPath, kind, declaredFlag)
			}
			if declared != nil && !declared.declared(pair) {
				addOnce("undeclared_field", boolPtr(false))
			}
			if IsSensitiveName(pair.Name) {
				var declaredFlag *bool
				if declared != nil {
					declaredFlag = boolPtr(declared.declared(pair))
				}
				addOnce("sensitive_field", declaredFlag)
			}
		})
	}

	findings := make([]models.ExposureFinding, 0, len(dedup))
	for _, finding := range dedup {
		findings = append(findings, *finding)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Operation != findings[j].Operation {
			return findings[i].Operation < findings[j].Operation
		}
		if findings[i].FieldPath != findings[j].FieldPath {
			return findings[i].FieldPath < findings[j].FieldPath
		}
		return findings[i].Kind < findings[j].Kind
	})
	report.Findings = findings
	for label := range noSchema {
		report.OperationsWithoutSchema = append(report.OperationsWithoutSchema, label)
	}
	sort.Strings(report.OperationsWithoutSchema)
	return report
}

func boolPtr(b bool) *bool { return &b }

// mergeDeclared keeps the most alarming declared flag across
// merged occurrences: undeclared (false) over unknown (nil) over
// declared (true), so the merged value does not depend on which
// status schema was seen first.
func mergeDeclared(a, b *bool) *bool {
	rank := func(v *bool) int {
		switch {
		case v == nil:
			return 1
		case !*v:
			return 2
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}

func addFinding(dedup map[[3]string]*models.ExposureFinding, exchange models.Exchange, operation, fieldPath, kind string, declared *bool) {
	// Normalise here too, so direct callers get the same
	// aggregation and redaction as the scan path. All three
	// are idempotent.
	identity := normalizeIdentity(exchange.IdentityLabel)
	method := normalizeMethod(exchange.Method)
	url := redactFindingURL(exchange.URL)
	operation = escapeControls(operation)
	fieldPath = escapeControls(fieldPath)

	key := [3]string{operation, fieldPath, kind}
	existing, ok := dedup[key]
	if !ok {
		dedup[key] = &models.ExposureFinding{
			IdentityLabel: identity,
			Method:        method,
			URL:           url,
			Operation:     operation,
			FieldPath:     fieldPath,
			Kind:          kind,
			Declared:      declared,
			Identities:    []string{identity},
			Occurrences:   1,
		}
		return
	}
	existing.Occurrences++
	existing.Declared = mergeDeclared(existing.Declared, declared)
	// Canonical representative: the lexicographically
	// smallest (identity, method, URL) seen, so reordering
	// the input cannot change the finding.
	candidate := identity + "\x00" + method + "\x00" + url
	current := existing.IdentityLabel + "\x00" + existing.Method + "\x00" + existing.URL
	if candidate < current {
		existing.IdentityLabel = identity
		existing.Method = method
		existing.URL = url
	}
	found := false
	for _, label := range existing.Identities {
		if label == identity {
			found = true
			break
		}
	}
	if !found {
		existing.Identities = append(existing.Identities, identity)
		sort.Strings(existing.Identities)
	}
}
