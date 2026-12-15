// Package hpp is the HTTP parameter pollution (HPP)
// inventory over recorded traffic.
//
// When the same parameter arrives more than once —
// `?id=1&id=2` in the query, twice in a form body, as a
// duplicate key in a JSON object, or once in the query
// and once in the body with different values — every
// layer of the stack makes its own choice: a WAF may
// inspect the first copy, the framework may hand the
// handler the last, a backend service may join them, and
// a JSON parser silently keeps only the final key. That
// disagreement is a classic auth/validation bypass
// shape: the value that was checked is not necessarily
// the value that was used, which matters most when the
// parameter carries identity, authorisation or money
// (id, user_id, account_id, tenant, role, admin, amount,
// price, redirect, url, token, owner).
//
// This module inventories what the recordings actually
// show, per (method, template, verdict, parameter,
// source). Only duplicates carrying DIFFERENT values
// count: `id=1&id=1` is common in legitimate clients
// (merged defaults, retried form fields) and every layer
// reads the same value either way, so same-value
// duplicates are not flagged at all.
//   - hpp_security_param_duplicated: a security-relevant
//     parameter duplicated with different values inside
//     one source, served 2xx. Loud.
//   - hpp_cross_source_collision: a security-relevant
//     parameter present in both query and body with
//     different values, served 2xx. Loud. (A
//     non-security cross-source collision folds into
//     hpp_param_duplicated with source "query+body".)
//   - hpp_param_duplicated_many: any parameter present
//     3+ times with different values in one source,
//     served 2xx. Loud: two copies can be an accident of
//     client merging; three different values is a shape
//     somebody constructed.
//   - hpp_param_duplicated: any other parameter present
//     twice with different values, or a non-security
//     query/body collision, served 2xx. Quiet inventory.
//   - hpp_refused_only: a different-valued duplicate
//     shape that was only ever refused (4xx) and never
//     served for that (method, template, parameter,
//     source). Quiet: the refusal is evidence validation
//     is working, recorded so the shape is known to have
//     been tried. Redirects (3xx) and server errors
//     (5xx) are neither served nor a validation refusal
//     and are ignored.
//
// Sources are "query", "body" (form-urlencoded request
// body), "json" (duplicate keys at the top level of a
// JSON object body — nested objects are not counted, and
// a top-level array is not scanned) and "query+body".
// The body kind comes from the recorded content-type
// when header capture recorded one; otherwise it is
// inferred from the body shape (a leading "{" is JSON, a
// strict name=value&… shape is a form). Parameter names
// are recorded (they are schema); parameter values are
// only compared in memory to tell "different" from
// "same" and are never recorded, hashed into the entry,
// or echoed in Detail.
//
// A verdict is a signal, never a finding. The framework
// may take the first (or last) copy consistently at
// every layer, in which case there is no disagreement to
// exploit — recorded traffic alone cannot show which
// copy each layer read. Only a live probe that varies
// the copies and watches which value takes effect (and
// whether a WAF/validator saw the other one) proves
// layer disagreement. Confirmation needs that probe and
// the Week 4 oracle, against lab/allowlisted targets
// with owned test accounts only.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated.
package hpp

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictSecurityDuplicated = "hpp_security_param_duplicated"
	VerdictCrossSource        = "hpp_cross_source_collision"
	VerdictDuplicatedMany     = "hpp_param_duplicated_many"
	VerdictDuplicated         = "hpp_param_duplicated"
	VerdictRefusedOnly        = "hpp_refused_only"
)

// Sources a duplicate shape was seen in.
const (
	SourceQuery     = "query"
	SourceBody      = "body"
	SourceJSON      = "json"
	SourceQueryBody = "query+body"
)

// manyCopies is the copy count at which a duplicated
// non-security parameter turns loud.
const manyCopies = 3

// securityParams are the parameter names whose value
// carries identity, authorisation, money or navigation
// weight — the names where layers disagreeing about
// which copy wins is a bypass, not a curiosity. Matching
// is on the normalised name (lower-cased, "_" and "-"
// removed), so user_id, userId and USER-ID all match;
// the recorded Param keeps the name as it appeared.
var securityParams = map[string]bool{
	"id": true, "userid": true, "accountid": true,
	"tenant": true, "role": true, "admin": true,
	"amount": true, "price": true, "redirect": true,
	"url": true, "token": true, "owner": true,
}

func isSecurityParam(name string) bool {
	norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(name))
	return securityParams[norm]
}

// Entry is one parameter-pollution signal for one
// (method, template, verdict, parameter, source).
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Param      string // parameter name only, never a value
	Source     string // SourceQuery | SourceBody | SourceJSON | SourceQueryBody
	MaxCopies  int    // most copies seen in one exchange (query+body: both sides summed)
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail explains the entry in one sentence, value-free.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictSecurityDuplicated:
		return fmt.Sprintf("security parameter %q arrived up to %d times with different values in the %s and was served 2xx; which copy each layer read is unproven — a live probe must vary the copies; %s",
			e.Param, e.MaxCopies, e.Source, seen)
	case VerdictCrossSource:
		return fmt.Sprintf("security parameter %q arrived in both query and body with different values (%d copies in total) and was served 2xx; which source wins per layer is unproven — a live probe must vary the copies; %s",
			e.Param, e.MaxCopies, seen)
	case VerdictDuplicatedMany:
		return fmt.Sprintf("parameter %q arrived up to %d times with different values in the %s and was served 2xx; %s",
			e.Param, e.MaxCopies, e.Source, seen)
	case VerdictDuplicated:
		if e.Source == SourceQueryBody {
			return fmt.Sprintf("parameter %q arrived in both query and body with different values and was served 2xx; %s",
				e.Param, seen)
		}
		return fmt.Sprintf("parameter %q arrived up to %d times with different values in the %s and was served 2xx; %s",
			e.Param, e.MaxCopies, e.Source, seen)
	case VerdictRefusedOnly:
		return fmt.Sprintf("parameter %q arrived with different values in the %s but was only ever refused (4xx), never served; validation appears to reject the duplicate; %s",
			e.Param, e.Source, seen)
	}
	return seen
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// observation is one different-valued duplicate shape in
// one exchange, before verdict assignment. Values have
// already been compared and dropped.
type observation struct {
	param  string
	source string
	copies int
	cross  bool
}

// verdictFor maps an observation to its served verdict
// and loudness.
func verdictFor(o observation) (string, bool) {
	security := isSecurityParam(o.param)
	switch {
	case o.cross && security:
		return VerdictCrossSource, true
	case o.cross:
		return VerdictDuplicated, false
	case security:
		return VerdictSecurityDuplicated, true
	case o.copies >= manyCopies:
		return VerdictDuplicatedMany, true
	default:
		return VerdictDuplicated, false
	}
}

// Analyze inventories parameter-pollution shapes in
// exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct {
		method, template, verdict, param, source string
	}
	// shapeKey identifies a duplicate shape regardless of
	// verdict, so a served shape suppresses its
	// refused-only twin.
	type shapeKey struct {
		method, template, param, source string
	}
	served := map[key]*Entry{}
	refused := map[shapeKey]*Entry{}
	servedShapes := map[shapeKey]bool{}

	record := func(dst *Entry, copies int, e models.Exchange) {
		dst.Hits++
		if copies > dst.MaxCopies {
			dst.MaxCopies = copies
		}
		if !contains(dst.Identities, e.IdentityLabel) {
			dst.Identities = append(dst.Identities, e.IdentityLabel)
		}
		if !containsInt(dst.Statuses, e.Status) {
			dst.Statuses = append(dst.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		isServed := e.Status >= 200 && e.Status <= 299
		isRefused := e.Status >= 400 && e.Status <= 499
		if !isServed && !isRefused {
			continue
		}
		obs := observations(e)
		if len(obs) == 0 {
			continue
		}
		template := templateOf(e.URL)
		for _, o := range obs {
			method := strings.ToUpper(e.Method)
			sk := shapeKey{method, template, o.param, o.source}
			if isServed {
				verdict, loud := verdictFor(o)
				k := key{method, template, verdict, o.param, o.source}
				en, ok := served[k]
				if !ok {
					en = &Entry{Template: template, Method: method,
						Verdict: verdict, Loud: loud, Param: o.param, Source: o.source}
					served[k] = en
				}
				record(en, o.copies, e)
				servedShapes[sk] = true
			} else {
				en, ok := refused[sk]
				if !ok {
					en = &Entry{Template: template, Method: method,
						Verdict: VerdictRefusedOnly, Param: o.param, Source: o.source}
					refused[sk] = en
				}
				record(en, o.copies, e)
			}
		}
	}

	out := make([]Entry, 0, len(served)+len(refused))
	for _, en := range served {
		out = append(out, finish(en))
	}
	for sk, en := range refused {
		if servedShapes[sk] {
			continue // served at least once: not refused-only
		}
		out = append(out, finish(en))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud // loud first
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
		if out[i].Param != out[j].Param {
			return out[i].Param < out[j].Param
		}
		return out[i].Source < out[j].Source
	})
	return out
}

func finish(en *Entry) Entry {
	sort.Strings(en.Identities)
	sort.Ints(en.Statuses)
	return *en
}

// paramValues groups one source's parameters: name ->
// values in arrival order. Values live only for the
// duration of one exchange's analysis.
type paramValues struct {
	order  []string
	values map[string][]string
	// comparable marks names whose every value can be
	// compared across sources (JSON objects/arrays
	// cannot; everything else can).
	comparable map[string]bool
}

func newParamValues() *paramValues {
	return &paramValues{values: map[string][]string{}, comparable: map[string]bool{}}
}

func (p *paramValues) add(name, value string, comparable bool) {
	if _, ok := p.values[name]; !ok {
		p.order = append(p.order, name)
		p.comparable[name] = true
	}
	p.values[name] = append(p.values[name], value)
	if !comparable {
		p.comparable[name] = false
	}
}

// duplicates returns the different-valued duplicate
// observations of one source.
func (p *paramValues) duplicates(source string) []observation {
	var out []observation
	for _, name := range p.order {
		vals := p.values[name]
		if len(vals) >= 2 && !allEqual(vals) {
			out = append(out, observation{param: name, source: source, copies: len(vals)})
		}
	}
	return out
}

func allEqual(vals []string) bool {
	for _, v := range vals[1:] {
		if v != vals[0] {
			return false
		}
	}
	return true
}

// observations extracts every different-valued duplicate
// shape of one exchange: within query, within body
// (form or JSON), and across query/body.
func observations(e models.Exchange) []observation {
	query := parseQuery(e.URL)
	body, bodySource := parseBody(e)

	out := query.duplicates(SourceQuery)
	out = append(out, body.duplicates(bodySource)...)

	// Cross-source: same name on both sides, comparable
	// values, and not every copy identical. Same-value
	// collisions are as benign as same-value duplicates.
	for _, name := range query.order {
		bodyVals, ok := body.values[name]
		if !ok || !body.comparable[name] {
			continue
		}
		all := []string{}
		for _, qv := range query.values[name] {
			if bodySource == SourceJSON {
				qv = "s:" + qv
			}
			all = append(all, qv)
		}
		all = append(all, bodyVals...)
		if !allEqual(all) {
			out = append(out, observation{
				param: name, source: SourceQueryBody,
				copies: len(all), cross: true,
			})
		}
	}
	return out
}

// parseQuery parses the URL query manually so duplicate
// names survive in arrival order (url.Values would keep
// them too, but manual parsing also drops malformed
// pairs instead of failing the whole query). Pairs with
// a bad percent-escape or an empty name are skipped.
// Only "&" separates pairs.
func parseQuery(rawURL string) *paramValues {
	p := newParamValues()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return p
	}
	parsePairs(p, parsed.RawQuery)
	return p
}

// parsePairs parses an application/x-www-form-urlencoded
// string (query or form body) into p.
func parsePairs(p *paramValues, s string) {
	for _, pair := range strings.Split(s, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(name)
		if err != nil || name == "" {
			continue
		}
		value, err = url.QueryUnescape(value)
		if err != nil {
			continue
		}
		p.add(name, value, true)
	}
}

// parseBody parses the request body as form pairs or as
// a JSON object, per the recorded content-type when one
// was captured, else by body shape. It returns the
// parameters and their source label; an unrecognised or
// malformed body yields no parameters.
func parseBody(e models.Exchange) (*paramValues, string) {
	empty := newParamValues()
	body := e.RequestBody
	if strings.TrimSpace(body) == "" {
		return empty, SourceBody
	}
	if ct, ok := models.HeaderValue(e.RequestHeaders, "content-type"); ok {
		ct = strings.ToLower(ct)
		switch {
		case strings.Contains(ct, "application/x-www-form-urlencoded"):
			p := newParamValues()
			parsePairs(p, body)
			return p, SourceBody
		case strings.Contains(ct, "json"):
			return parseJSONBody(body), SourceJSON
		default:
			return empty, SourceBody
		}
	}
	// No recorded content-type: infer from shape.
	if strings.HasPrefix(strings.TrimSpace(body), "{") {
		return parseJSONBody(body), SourceJSON
	}
	if formShaped(body) {
		p := newParamValues()
		parsePairs(p, body)
		return p, SourceBody
	}
	return empty, SourceBody
}

// formShaped reports whether a body is strictly
// name=value pairs joined by "&", the shape a form post
// has and free text almost never does.
func formShaped(body string) bool {
	for _, pair := range strings.Split(body, "&") {
		name, _, found := strings.Cut(pair, "=")
		if !found || name == "" {
			return false
		}
		for _, r := range name {
			ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || strings.ContainsRune("_-.[]%+", r)
			if !ok {
				return false
			}
		}
	}
	return true
}

// parseJSONBody scans the top level of a JSON object
// body for duplicate keys. encoding/json cannot be used:
// it silently keeps the last duplicate, which is exactly
// the behaviour under inventory. A malformed body yields
// no parameters at all — partial scans of broken JSON
// would invent shapes.
func parseJSONBody(body string) *paramValues {
	p := newParamValues()
	s := &jsonScanner{s: body}
	s.skipWS()
	if !s.consume('{') {
		return p
	}
	s.skipWS()
	if s.consume('}') {
		if s.atEnd() {
			return p
		}
		return newParamValues()
	}
	for {
		s.skipWS()
		key, ok := s.parseString()
		if !ok {
			return newParamValues()
		}
		s.skipWS()
		if !s.consume(':') {
			return newParamValues()
		}
		s.skipWS()
		value, comparable, ok := s.parseValue(0)
		if !ok {
			return newParamValues()
		}
		p.add(key, value, comparable)
		s.skipWS()
		if s.consume('}') {
			break
		}
		if !s.consume(',') {
			return newParamValues()
		}
	}
	if !s.atEnd() {
		return newParamValues()
	}
	return p
}

// maxJSONDepth caps nested-value skipping so a
// pathological body cannot exhaust the stack.
const maxJSONDepth = 100

// jsonScanner is a minimal strict JSON scanner: enough
// to walk one object level and skip nested values
// without interpreting them.
type jsonScanner struct {
	s string
	i int
}

func (s *jsonScanner) skipWS() {
	for s.i < len(s.s) {
		switch s.s[s.i] {
		case ' ', '\t', '\n', '\r':
			s.i++
		default:
			return
		}
	}
}

func (s *jsonScanner) consume(c byte) bool {
	if s.i < len(s.s) && s.s[s.i] == c {
		s.i++
		return true
	}
	return false
}

// atEnd reports whether only whitespace remains.
func (s *jsonScanner) atEnd() bool {
	s.skipWS()
	return s.i == len(s.s)
}

// parseString parses a JSON string at the cursor and
// returns its decoded value, so an escaped key
// ("i\u0064") compares equal to its plain spelling.
func (s *jsonScanner) parseString() (string, bool) {
	if !s.consume('"') {
		return "", false
	}
	var b strings.Builder
	for s.i < len(s.s) {
		c := s.s[s.i]
		switch {
		case c == '"':
			s.i++
			return b.String(), true
		case c == '\\':
			s.i++
			if s.i >= len(s.s) {
				return "", false
			}
			esc := s.s[s.i]
			s.i++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, ok := s.parseUnicodeEscape()
				if !ok {
					return "", false
				}
				b.WriteRune(r)
			default:
				return "", false
			}
		case c < 0x20:
			return "", false // unescaped control character
		default:
			b.WriteByte(c)
			s.i++
		}
	}
	return "", false // unterminated
}

// parseUnicodeEscape parses the XXXX of a \uXXXX escape
// (cursor is just past the "u"), combining surrogate
// pairs. A lone surrogate decodes to U+FFFD, as
// encoding/json does.
func (s *jsonScanner) parseUnicodeEscape() (rune, bool) {
	r, ok := s.hex4()
	if !ok {
		return 0, false
	}
	if r >= 0xD800 && r <= 0xDBFF {
		// High surrogate: combine with a following
		// \uDC00–\uDFFF if one is present.
		save := s.i
		if s.i+1 < len(s.s) && s.s[s.i] == '\\' && s.s[s.i+1] == 'u' {
			s.i += 2
			if lo, ok := s.hex4(); ok && lo >= 0xDC00 && lo <= 0xDFFF {
				return 0x10000 + (r-0xD800)<<10 + (lo - 0xDC00), true
			}
			s.i = save
		}
		return 0xFFFD, true
	}
	if r >= 0xDC00 && r <= 0xDFFF {
		return 0xFFFD, true
	}
	return r, true
}

func (s *jsonScanner) hex4() (rune, bool) {
	if s.i+4 > len(s.s) {
		return 0, false
	}
	var r rune
	for j := 0; j < 4; j++ {
		c := s.s[s.i+j]
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r += rune(c - '0')
		case c >= 'a' && c <= 'f':
			r += rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r += rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	s.i += 4
	return r, true
}

// parseValue parses one JSON value at the cursor and
// returns its comparison form: the decoded string for
// strings, the raw token for numbers/booleans/null, and
// whitespace-normalised raw text for objects/arrays
// (comparable=false for those two — a query value can
// never be meaningfully compared with a JSON object).
// Number tokens compare as written: 1 and 1.0 count as
// different copies, which is the conservative reading
// for a pollution inventory.
func (s *jsonScanner) parseValue(depth int) (string, bool, bool) {
	if depth > maxJSONDepth || s.i >= len(s.s) {
		return "", false, false
	}
	switch c := s.s[s.i]; {
	case c == '"':
		v, ok := s.parseString()
		return "s:" + v, true, ok
	case c == '{' || c == '[':
		start := s.i
		if !s.skipComposite(depth) {
			return "", false, false
		}
		return "c:" + normalizeRaw(s.s[start:s.i]), false, true
	case c == 't':
		return s.parseLiteral("true")
	case c == 'f':
		return s.parseLiteral("false")
	case c == 'n':
		return s.parseLiteral("null")
	default:
		return s.parseNumber()
	}
}

func (s *jsonScanner) parseLiteral(word string) (string, bool, bool) {
	if strings.HasPrefix(s.s[s.i:], word) {
		s.i += len(word)
		return "l:" + word, true, true
	}
	return "", false, false
}

// parseNumber validates and consumes a JSON number.
func (s *jsonScanner) parseNumber() (string, bool, bool) {
	start := s.i
	if s.i < len(s.s) && s.s[s.i] == '-' {
		s.i++
	}
	if s.i >= len(s.s) {
		return "", false, false
	}
	if s.s[s.i] == '0' {
		s.i++
	} else if s.s[s.i] >= '1' && s.s[s.i] <= '9' {
		for s.i < len(s.s) && s.s[s.i] >= '0' && s.s[s.i] <= '9' {
			s.i++
		}
	} else {
		return "", false, false
	}
	if s.i < len(s.s) && s.s[s.i] == '.' {
		s.i++
		if s.i >= len(s.s) || s.s[s.i] < '0' || s.s[s.i] > '9' {
			return "", false, false
		}
		for s.i < len(s.s) && s.s[s.i] >= '0' && s.s[s.i] <= '9' {
			s.i++
		}
	}
	if s.i < len(s.s) && (s.s[s.i] == 'e' || s.s[s.i] == 'E') {
		s.i++
		if s.i < len(s.s) && (s.s[s.i] == '+' || s.s[s.i] == '-') {
			s.i++
		}
		if s.i >= len(s.s) || s.s[s.i] < '0' || s.s[s.i] > '9' {
			return "", false, false
		}
		for s.i < len(s.s) && s.s[s.i] >= '0' && s.s[s.i] <= '9' {
			s.i++
		}
	}
	return "n:" + s.s[start:s.i], true, true
}

// skipComposite skips a nested object or array,
// validating its structure (strings, keys, colons,
// commas) without recording anything inside it —
// duplicate keys below the top level are not this
// module's signal.
func (s *jsonScanner) skipComposite(depth int) bool {
	open := s.s[s.i]
	closeByte := byte('}')
	if open == '[' {
		closeByte = ']'
	}
	s.i++
	s.skipWS()
	if s.consume(closeByte) {
		return true
	}
	for {
		s.skipWS()
		if open == '{' {
			if _, ok := s.parseString(); !ok {
				return false
			}
			s.skipWS()
			if !s.consume(':') {
				return false
			}
			s.skipWS()
		}
		if _, _, ok := s.parseValue(depth + 1); !ok {
			return false
		}
		s.skipWS()
		if s.consume(closeByte) {
			return true
		}
		if !s.consume(',') {
			return false
		}
	}
}

// normalizeRaw strips whitespace outside strings from a
// raw JSON composite so two copies differing only in
// formatting compare equal.
func normalizeRaw(raw string) string {
	var b strings.Builder
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(raw) {
				i++
				b.WriteByte(raw[i])
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
			b.WriteByte(c)
		case ' ', '\t', '\n', '\r':
			// formatting only: drop
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of an endpoint.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		if models.IsTokenPathSegment(seg) {
			segments = append(segments, "{redacted}")
		} else if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number. Token-shaped segments are not IDs.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg) || models.IsOpaqueIDSegment(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}
