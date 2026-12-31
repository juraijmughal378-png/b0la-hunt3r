package evidence

// Multi-leg replay script (2026-12-24, Week 4 audit gap 2).
//
// Before today replay.sh replayed only the accessed-as
// leg: a reviewer could re-prove "B got A's object" but
// could not re-check the legs that make that meaningful
// (owner baseline shows the object is A's, the second
// clean run reproduces it, the unauthenticated control
// shows it is not public). The script now carries every
// captured leg, in matrix order, each labelled with the
// status recorded at capture time.
//
// Safety rules, unchanged in spirit:
//   - credentials come only from environment variables
//     (B0LA_OWNER_AUTH / B0LA_ACCESSED_AS_AUTH); nothing
//     raw is baked in, URLs/bodies pass the same
//     redaction + shell-quoting as before;
//   - the owner leg is opt-in (skipped with a message
//     when B0LA_OWNER_AUTH is unset) so existing
//     accessed-only usage keeps working;
//   - a state-changing finding still auto-replays
//     exactly ONE accessed leg: the reproduction and
//     control legs are described in comments, never
//     auto-run, because re-running a delete/write to
//     "check" it would change the target again;
//   - a leg whose recorded method is state-changing
//     (PUT/PATCH/DELETE) is never auto-run as a
//     baseline/control either.
//
// Adversarial review (2026-12-24, lane E) hardened
// this further: POST is state-changing unless the body
// is demonstrably a GraphQL query (a POST mutation
// classed as a read previously auto-ran up to four
// times), _method tunnels and GraphQL mutations over
// GET count as writes, non-first legs must share the
// first leg's origin (an owner/admin credential must
// never be sent to a different host named only by a
// baseline/control leg) and carry the identity their
// env var belongs to, bodies use --data-raw (plain
// --data @file would read a local file), the URL sits
// behind -- and must be http/https (a dash-led or
// file:// control URL is curl-option/protocol
// injection), and curl runs with -q so a reviewer's
// ~/.curlrc cannot add credentials to the
// unauthenticated leg or redirect output.
//
// POSIX review (2026-12-24, lane AH) executed the
// script under sh/dash against a stub curl: hostile
// URL/body/method/auth values arrive as single inert
// arguments. It also fixed proxy-environment steering
// (--noproxy '*'), HEAD legs waiting for a body
// (--head), unbounded leg time (--max-time 30),
// transport failures exiting 0, NUL bytes silently
// altering a leg, and CR/LF auth values injecting
// headers. See replay_posix_review_20261224_test.go.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// replayLeg is one curl leg of the multi-leg script.
type replayLeg struct {
	title    string // human label, printed before the leg
	expected int    // status recorded at capture (0 = unknown)
	ex       models.Exchange
	authEnv  string // env var holding Authorization value; "" = no auth
	optional bool   // skip with a message when authEnv is unset
}

// legMethodStateChanging reports whether a method is
// outside the safe/read-only set. POST is included:
// most POSTs change state, and the one read-only POST
// shape this tool captures (a GraphQL query) is judged
// from the body by legExchangeStateChanging, never by
// the method alone. Custom verbs (PURGE, MOVE, ...)
// are state-changing until proven otherwise.
func legMethodStateChanging(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS", "QUERY":
		return false
	}
	return true
}

// legExchangeStateChanging judges a whole recorded
// exchange: safe method, no _method tunnel to a write
// verb, and no GraphQL mutation/subscription in the
// body or URL. A POST is read-only only when its body
// is demonstrably a GraphQL query document (JSON
// query field, form query field, or raw document);
// a persisted-query hash, an empty body or a REST
// body proves nothing, so it stays state-changing.
func legExchangeStateChanging(ex models.Exchange) bool {
	if tunnel := methodTunnelWriteVerb(ex.URL, ex.RequestBody); tunnel {
		return true
	}
	if jsonBodyDuplicateKeys(ex.RequestBody) {
		// Duplicate JSON keys mean different parsers
		// see different requests: Go's decoder keeps
		// the last "query", a first-wins server keeps
		// the first — so {"query":"mutation{...}",
		// "query":"{me}"} judged as a read here can
		// execute as a mutation there (lane M
		// 2026-12-25). The leg is state-changing
		// until proven otherwise, whatever its method.
		return true
	}
	docs, demonstrable := graphqlDocuments(ex)
	for _, doc := range docs {
		if graphqlDocStateChanging(doc) {
			return true
		}
	}
	method := strings.ToUpper(strings.TrimSpace(ex.Method))
	if method == "POST" {
		if !demonstrable || len(docs) == 0 {
			return true
		}
		for _, doc := range docs {
			if !graphqlDocIsQuery(doc) {
				return true
			}
		}
		return false
	}
	return legMethodStateChanging(method)
}

var jsonMethodOverrideRe = regexp.MustCompile(
	`(?i)["']_method["']\s*:\s*["']([^"']+)["']`)

// methodTunnelWriteVerb reports whether a _method
// override (URL query, matrix parameter, form body or
// JSON field) names a non-safe verb. Every occurrence
// is judged: frameworks disagree on first-vs-last
// duplicate wins, so a safe first spelling must not
// hide a later write.
func methodTunnelWriteVerb(rawURL, body string) bool {
	var values []string
	path := rawURL
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, seg := range strings.Split(path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			values = append(values, tunnelValuesIn(seg[i+1:])...)
		}
	}
	if i := strings.IndexByte(rawURL, '?'); i >= 0 {
		q := rawURL[i+1:]
		if j := strings.IndexByte(q, '#'); j >= 0 {
			q = q[:j]
		}
		values = append(values, tunnelValuesIn(q)...)
	}
	values = append(values, tunnelValuesIn(body)...)
	for _, m := range jsonMethodOverrideRe.FindAllStringSubmatch(body, -1) {
		values = append(values, m[1])
	}
	// Decoded JSON keys too (lane M 2026-12-25): the
	// regex sees the raw spelling, so a key written
	// "\u005fmethod" — which every JSON parser decodes
	// to _method — slipped the tunnel check.
	values = append(values, jsonMethodOverrideValues(body)...)
	for _, v := range values {
		if legMethodStateChanging(v) {
			return true
		}
	}
	return false
}

func tunnelValuesIn(pairs string) []string {
	var out []string
	for _, pair := range strings.FieldsFunc(pairs, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		if !strings.Contains(pair, "=") {
			// "_method%3DDELETE": a framework that
			// percent-decodes the pair before splitting
			// it sees the tunnel the raw spelling hides
			// (lane M 2026-12-25).
			if un, err := url.QueryUnescape(pair); err == nil {
				pair = un
			}
		}
		name, value, _ := strings.Cut(pair, "=")
		if un, err := url.QueryUnescape(name); err == nil {
			name = un
		}
		name = strings.TrimSpace(name)
		if i := strings.IndexByte(name, '['); i >= 0 {
			name = name[:i]
		}
		if !strings.EqualFold(name, "_method") {
			continue
		}
		if un, err := url.QueryUnescape(value); err == nil {
			value = un
		}
		if v := strings.TrimSpace(value); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// jsonBodyDuplicateKeys reports whether body is a JSON
// object/array carrying a duplicate object key at any
// depth. A body that is not JSON, or does not parse,
// reports false — other checks judge those shapes.
func jsonBodyDuplicateKeys(body string) bool {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
	dup, ok := scanJSONValue(dec)
	return ok && dup
}

// scanJSONValue token-scans one JSON value, reporting
// (duplicateKeySeen, wellFormed).
func scanJSONValue(dec *json.Decoder) (bool, bool) {
	tok, err := dec.Token()
	if err != nil {
		return false, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return false, true
	}
	dup := false
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false, false
			}
			key, _ := keyTok.(string)
			if seen[key] {
				dup = true
			}
			seen[key] = true
			innerDup, ok := scanJSONValue(dec)
			if !ok {
				return false, false
			}
			dup = dup || innerDup
		}
	case '[':
		for dec.More() {
			innerDup, ok := scanJSONValue(dec)
			if !ok {
				return false, false
			}
			dup = dup || innerDup
		}
	default:
		return false, false
	}
	if _, err := dec.Token(); err != nil { // closing delim
		return false, false
	}
	return dup, true
}

// jsonMethodOverrideValues returns every string value
// of a decoded "_method" key at any depth of a JSON
// body (escape spellings included, since the decoder
// has already folded them).
func jsonMethodOverrideValues(body string) []string {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return nil
	}
	var v any
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(node any) {
		switch t := node.(type) {
		case map[string]any:
			for key, val := range t {
				if strings.EqualFold(strings.TrimSpace(key), "_method") {
					if s, ok := val.(string); ok {
						out = append(out, s)
					}
				}
				walk(val)
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(v)
	return out
}

// graphqlDocuments extracts the GraphQL documents an
// exchange carries (URL query parameter plus body).
// demonstrable is false when a POST body exists but
// no query document can be extracted from it — the
// caller must then treat the leg as state-changing.
func graphqlDocuments(ex models.Exchange) (docs []string, demonstrable bool) {
	demonstrable = true
	if u, err := url.Parse(ex.URL); err == nil {
		docs = append(docs, u.Query()["query"]...)
	}
	body := strings.TrimSpace(ex.RequestBody)
	if body == "" {
		return docs, demonstrable
	}
	// JSON envelope (single or batch): decode so a
	// \u006dutation spelling is judged as the mutation
	// the server will see, not as inert text.
	if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
		var v any
		if err := json.Unmarshal([]byte(body), &v); err == nil {
			queries, ok := jsonGraphQLQueries(v)
			if !ok {
				return docs, false
			}
			return append(docs, queries...), demonstrable
		}
		// Not JSON: fall through to raw-document form.
	}
	// Form envelope: query=<document>.
	if strings.Contains(body, "query=") {
		for _, pair := range strings.FieldsFunc(body, func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			name, value, _ := strings.Cut(pair, "=")
			if name != "query" {
				continue
			}
			if un, err := url.QueryUnescape(value); err == nil {
				value = un
			}
			docs = append(docs, value)
		}
		if len(docs) > 0 {
			return docs, demonstrable
		}
	}
	// Raw GraphQL document body.
	trimmed := stripGraphQLComments(body)
	switch {
	case strings.HasPrefix(trimmed, "{"),
		hasWordPrefix(trimmed, "query"),
		hasWordPrefix(trimmed, "mutation"),
		hasWordPrefix(trimmed, "subscription"),
		hasWordPrefix(trimmed, "fragment"):
		return append(docs, body), demonstrable
	}
	return docs, false
}

func jsonGraphQLQueries(v any) ([]string, bool) {
	switch t := v.(type) {
	case map[string]any:
		q, ok := t["query"].(string)
		if !ok || strings.TrimSpace(q) == "" {
			return nil, false
		}
		return []string{q}, true
	case []any:
		if len(t) == 0 {
			return nil, false
		}
		var out []string
		for _, item := range t {
			queries, ok := jsonGraphQLQueries(item)
			if !ok {
				return nil, false
			}
			out = append(out, queries...)
		}
		return out, true
	}
	return nil, false
}

func hasWordPrefix(s, word string) bool {
	if !strings.HasPrefix(s, word) {
		return false
	}
	rest := s[len(word):]
	return rest == "" || !isGraphQLNameChar(rune(rest[0]))
}

func isGraphQLNameChar(r rune) bool {
	return r == '_' || '0' <= r && r <= '9' ||
		'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z'
}

// stripGraphQLComments removes # comments (outside
// strings) so a leading comment cannot hide the
// operation keyword, and a commented-out mutation is
// not judged as a live one.
func stripGraphQLComments(doc string) string {
	var b strings.Builder
	for i := 0; i < len(doc); {
		c := doc[i]
		switch {
		case c == '"':
			end := graphqlStringEnd(doc, i)
			b.WriteString(doc[i:end])
			i = end
		case c == '#':
			for i < len(doc) && doc[i] != '\n' {
				i++
			}
		default:
			b.WriteByte(c)
			i++
		}
	}
	return strings.TrimSpace(b.String())
}

// graphqlStringEnd returns the index just past the
// string starting at i (block or single-line).
func graphqlStringEnd(doc string, i int) int {
	if strings.HasPrefix(doc[i:], `"""`) {
		if j := strings.Index(doc[i+3:], `"""`); j >= 0 {
			return i + 3 + j + 3
		}
		return len(doc)
	}
	for j := i + 1; j < len(doc); j++ {
		if doc[j] == '\\' {
			j++
			continue
		}
		if doc[j] == '"' || doc[j] == '\n' {
			return j + 1
		}
	}
	return len(doc)
}

// graphqlTopLevelWords returns the name tokens at
// brace/paren depth zero — the operation keywords —
// with strings and comments removed. A field named
// "mutation" inside a selection set is not an
// operation and does not appear here; an operation
// named mutation anywhere at top level does, even
// when operationName selects a different operation,
// because the document as sent can execute it.
func graphqlTopLevelWords(doc string) (words []string, shorthand bool) {
	doc = stripGraphQLComments(doc)
	depth, parens := 0, 0
	for i := 0; i < len(doc); {
		c := doc[i]
		switch {
		case c == '"':
			i = graphqlStringEnd(doc, i)
		case c == '{':
			if depth == 0 && parens == 0 && len(words) == 0 {
				shorthand = true
			}
			depth++
			i++
		case c == '}':
			depth--
			i++
		case c == '(':
			parens++
			i++
		case c == ')':
			parens--
			i++
		case isGraphQLNameChar(rune(c)) && !(c >= '0' && c <= '9'):
			j := i
			for j < len(doc) && isGraphQLNameChar(rune(doc[j])) {
				j++
			}
			if depth == 0 && parens == 0 {
				words = append(words, doc[i:j])
			}
			i = j
		default:
			i++
		}
	}
	return words, shorthand
}

func graphqlDocStateChanging(doc string) bool {
	words, _ := graphqlTopLevelWords(doc)
	for _, w := range words {
		if w == "mutation" || w == "subscription" {
			return true
		}
	}
	return false
}

func graphqlDocIsQuery(doc string) bool {
	words, shorthand := graphqlTopLevelWords(doc)
	if graphqlDocStateChanging(doc) {
		return false
	}
	if shorthand {
		return true
	}
	for _, w := range words {
		if w == "query" {
			return true
		}
	}
	return false
}

// sameOriginAsFirst reports whether a non-first leg
// shares the first leg's scheme and host (default
// ports normalised). Baseline/control legs are not in
// the proof contract, so without this an owner/admin
// credential could be sent to any host a leg record
// names, or downgraded from https to http.
func sameOriginAsFirst(firstURL, legURL string) bool {
	origin := func(raw string) (string, bool) {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			return "", false
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", false
		}
		host := strings.ToLower(u.Hostname())
		port := u.Port()
		if (scheme == "https" && port == "443") ||
			(scheme == "http" && port == "80") {
			port = ""
		}
		if host == "" {
			return "", false
		}
		return scheme + "://" + host + ":" + port, true
	}
	first, ok1 := origin(firstURL)
	leg, ok2 := origin(legURL)
	return ok1 && ok2 && first == leg
}

// unauthenticatedLabel reports whether an identity
// label names the no-credentials control (empty is
// accepted: older captures did not label it).
func unauthenticatedLabel(label string) bool {
	switch proofcontract.FoldIdentityLabel(label) {
	case "", "unauthenticated", "anonymous", "none", "no-auth":
		return true
	}
	return false
}

// writeReplayPreamble emits the shared script setup.
// The curl function forces -q (ignore ~/.curlrc) on
// every leg: a config file could otherwise add
// credential headers to the unauthenticated control,
// follow redirects, or write output to a file. -q is
// only honoured as curl's first argument, hence the
// wrapper instead of a per-leg flag.
//
// POSIX review (2026-12-24, lane AH): -q does not stop
// the proxy environment (http_proxy and friends steered
// legs, Authorization included, through a proxy), so
// every leg also carries --noproxy '*'; every leg is
// bounded by --max-time 30 (the replay engine's own
// timeout) so one slow leg cannot hang the matrix; an
// auth value containing CR/LF is refused before any leg
// runs (curl sends it verbatim, injecting headers); and
// transport failures are tallied so the script exits 1
// when any auto-run leg never reached the target, while
// still running every remaining leg.
func writeReplayPreamble(b *strings.Builder, requiredEnv, optionalEnv string) {
	b.WriteString("set -eu\n")
	b.WriteString("# Execute this script, do not source it: set -eu and the\n")
	b.WriteString("# final exit status apply to the script itself.\n")
	b.WriteString("# -q: ignore ~/.curlrc so no config file adds credentials,\n")
	b.WriteString("# redirects or output files to any leg. Each leg also sets\n")
	b.WriteString("# --noproxy '*' (the proxy environment must not steer a leg,\n")
	b.WriteString("# credential included, through a proxy) and --max-time 30\n")
	b.WriteString("# (one slow leg must not hang the whole matrix).\n")
	b.WriteString("curl() { command curl -q \"$@\"; }\n")
	b.WriteString("b0la_failed=0\n")
	b.WriteString("b0la_cr=$(printf '\\r')\n")
	b.WriteString("b0la_nl=$(printf '\\nx')\n")
	b.WriteString("b0la_nl=${b0la_nl%x}\n")
	b.WriteString("b0la_check_auth() {\n")
	b.WriteString("  case \"$1\" in\n")
	b.WriteString("    *\"$b0la_cr\"*|*\"$b0la_nl\"*)\n")
	b.WriteString("      echo \"error: $2 contains CR/LF; refusing to send it as a header\" >&2\n")
	b.WriteString("      exit 2 ;;\n")
	b.WriteString("  esac\n")
	b.WriteString("}\n")
	fmt.Fprintf(b, ": \"${%s:?set %s}\"\n", requiredEnv, requiredEnv)
	fmt.Fprintf(b, "b0la_check_auth \"$%s\" %s\n", requiredEnv, requiredEnv)
	fmt.Fprintf(b, "b0la_check_auth \"${%s:-}\" %s\n", optionalEnv, optionalEnv)
}

// writeReplayFooter closes the script with the tallied
// transport-failure status. HTTP error statuses are
// data (curl -i exits 0 on them; the recorded status
// is printed above each leg), never script failure.
func writeReplayFooter(b *strings.Builder) {
	b.WriteString("# Exit status: 0 when every auto-run leg reached the target,\n")
	b.WriteString("# 1 when any leg failed at transport level. HTTP error\n")
	b.WriteString("# statuses are evidence, not script failure.\n")
	b.WriteString("exit \"$b0la_failed\"\n")
}

// writeCurlLeg emits one labelled curl invocation.
// Titles are fixed strings from this file (never caller
// data), so they are safe to single-quote as-is. The
// URL sits behind -- (a dash-led URL is data, never a
// curl option) and must be http/https (file:// and
// friends would read the reviewer's machine); the
// body uses --data-raw (plain --data @path would send
// a local file's contents to the target). A transport
// failure is reported, tallied for the final exit
// status, and the remaining legs still run: curl -i
// without -f already exits 0 on HTTP error statuses,
// so only transport errors reach the || branch, and
// one dead leg must not hide the rest of the matrix
// under set -e. A HEAD leg with no recorded body uses
// --head: -X HEAD makes curl wait for a body that by
// definition never comes. A recorded method or body
// containing a NUL byte is never auto-replayed: argv
// cannot carry NUL and dash drops it silently, which
// would replay an altered request (lane AH).
func writeCurlLeg(b *strings.Builder, in Input, leg replayLeg) {
	scrubbed := scrubEvidenceURL(redactValues(leg.ex.URL, redactValuesFor(in)))
	if u, err := url.Parse(scrubbed); err != nil ||
		(!strings.EqualFold(u.Scheme, "http") &&
			!strings.EqualFold(u.Scheme, "https")) || u.Host == "" {
		fmt.Fprintf(b, "# %s not auto-replayed: recorded URL is not an http/https URL.\n",
			leg.title)
		return
	}
	if strings.ContainsRune(leg.ex.Method, 0) ||
		strings.ContainsRune(leg.ex.RequestBody, 0) {
		fmt.Fprintf(b, "# %s not auto-replayed: recorded method/body contains a NUL\n",
			leg.title)
		b.WriteString("# byte, which cannot be passed to curl without altering it.\n")
		return
	}
	fmt.Fprintf(b, "echo %s\n", shellQuote("== "+leg.title+" =="))
	if leg.expected > 0 {
		fmt.Fprintf(b, "# recorded status at capture: %d\n", leg.expected)
	}
	method := redactValues(leg.ex.Method, redactValuesFor(in))
	curl := func(indent string) {
		if strings.EqualFold(strings.TrimSpace(method), "HEAD") &&
			leg.ex.RequestBody == "" {
			fmt.Fprintf(b, "%scurl -sS -i --head --noproxy '*' --max-time 30 \\\n",
				indent)
		} else {
			fmt.Fprintf(b, "%scurl -sS -i -X %s --noproxy '*' --max-time 30 \\\n",
				indent, shellMethod(method))
		}
		if leg.authEnv != "" {
			fmt.Fprintf(b, "%s  -H \"Authorization: $%s\"", indent, leg.authEnv)
		} else {
			// Explicitly empty Authorization: the control
			// leg sends no credential even if the
			// environment or a proxy would add one.
			fmt.Fprintf(b, "%s  -H \"Authorization:\"", indent)
		}
		if leg.ex.RequestBody != "" {
			fmt.Fprintf(b, " \\\n%s  --data-raw %s", indent,
				shellQuote(redactValues(leg.ex.RequestBody, redactValuesFor(in))))
		}
		fmt.Fprintf(b, " \\\n%s  -- %s || { echo \"warning: leg failed with curl exit $? (transport error); continuing\"; b0la_failed=1; }\n",
			indent, shellQuote(scrubbed))
	}
	if leg.optional && leg.authEnv != "" {
		fmt.Fprintf(b, "if [ -n \"${%s:-}\" ]; then\n", leg.authEnv)
		curl("  ")
		b.WriteString("else\n")
		fmt.Fprintf(b, "  echo %s\n", shellQuote(
			"skipped: set "+leg.authEnv+" to replay this leg"))
		b.WriteString("fi\n")
		return
	}
	curl("")
}

// multiLegReplayScript builds the object-level replay
// script with every captured leg. It replaces the
// single-leg script; function-level (BFLA) packs keep
// functionReplayScript.
func multiLegReplayScript(in Input) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# B0LA-HUNT3R evidence replay — authorised lab targets only.\n")
	stateChanging := stateChangingReplay(in)
	if stateChanging {
		b.WriteString("# WARNING: this replays a state-changing write against the canary\n")
		b.WriteString("# object. Re-plant the canary first and restore/clean up after.\n")
		b.WriteString("# Only ONE accessed leg is auto-replayed; the reproduction leg\n")
		b.WriteString("# is listed as a comment so checking the pack does not change\n")
		b.WriteString("# the target a second time. Read-only baseline/control legs\n")
		b.WriteString("# may still run.\n")
	} else {
		b.WriteString("# Legs run in comparison-matrix order: owner baseline (opt-in),\n")
		b.WriteString("# cross-identity run 1, cross-identity run 2 (reproduction),\n")
		b.WriteString("# then the unauthenticated control when one was captured.\n")
	}
	b.WriteString("# Set B0LA_ACCESSED_AS_AUTH to the accessed-as identity's Authorization\n")
	b.WriteString("# header value; optionally set B0LA_OWNER_AUTH for the owner baseline.\n")
	writeReplayPreamble(&b, "B0LA_ACCESSED_AS_AUTH", "B0LA_OWNER_AUTH")

	// Owner baseline: read-only legs only, opt-in auth,
	// same origin as run 1 (the owner credential must
	// never be sent to a host only this leg names).
	switch {
	case in.Baseline.URL == "":
	case legExchangeStateChanging(in.Baseline):
		b.WriteString("# leg 1 (owner baseline) not auto-replayed: recorded request is not read-only.\n")
	case !sameOriginAsFirst(in.First.Exchange.URL, in.Baseline.URL):
		b.WriteString("# leg 1 (owner baseline) not auto-replayed: its origin differs from run 1.\n")
	default:
		writeCurlLeg(&b, in, replayLeg{
			title:    "leg 1: owner baseline (A -> A)",
			expected: in.Baseline.Status,
			ex:       in.Baseline,
			authEnv:  "B0LA_OWNER_AUTH",
			optional: true,
		})
	}

	// Accessed run 1: always, required auth.
	writeCurlLeg(&b, in, replayLeg{
		title:    "leg 2: cross-identity run 1 (B -> A)",
		expected: in.First.Exchange.Status,
		ex:       in.First.Exchange,
		authEnv:  "B0LA_ACCESSED_AS_AUTH",
	})

	// Accessed run 2 (reproduction): read-only findings
	// only; never re-fire a write/delete to verify.
	if in.Second.Exchange.URL != "" {
		if stateChanging || legExchangeStateChanging(in.Second.Exchange) {
			b.WriteString("# leg 3 (cross-identity run 2, reproduction) not auto-replayed:\n")
			b.WriteString("# re-running it would repeat the state change. It confirmed at\n")
			fmt.Fprintf(&b, "# capture with recorded status %d; re-plant and replay leg 2\n", in.Second.Exchange.Status)
			b.WriteString("# manually if a second live reproduction is required.\n")
		} else if !sameOriginAsFirst(in.First.Exchange.URL, in.Second.Exchange.URL) {
			b.WriteString("# leg 3 (cross-identity run 2) not auto-replayed: its origin\n")
			b.WriteString("# differs from run 1, so the accessed-as credential is not sent there.\n")
		} else {
			writeCurlLeg(&b, in, replayLeg{
				title:    "leg 3: cross-identity run 2 (B -> A, reproduction)",
				expected: in.Second.Exchange.Status,
				ex:       in.Second.Exchange,
				authEnv:  "B0LA_ACCESSED_AS_AUTH",
			})
		}
	}

	// Unauthenticated control: no credentials at all.
	// A state-changing control (POST mutation, _method
	// tunnel, PUT baseline-style write) is never
	// auto-run: "unauthenticated" does not mean
	// harmless when the endpoint is public.
	if in.Unauthenticated != nil && in.Unauthenticated.Exchange.URL != "" {
		ex := in.Unauthenticated.Exchange
		switch {
		case legExchangeStateChanging(ex):
			b.WriteString("# leg 4 (unauthenticated control) not auto-replayed: recorded\n")
			b.WriteString("# request is not read-only.\n")
		case !unauthenticatedLabel(ex.IdentityLabel):
			b.WriteString("# leg 4 (unauthenticated control) not auto-replayed: the leg\n")
			b.WriteString("# is not labelled as the unauthenticated identity.\n")
		case !sameOriginAsFirst(in.First.Exchange.URL, ex.URL):
			b.WriteString("# leg 4 (unauthenticated control) not auto-replayed: its\n")
			b.WriteString("# origin differs from run 1.\n")
		default:
			writeCurlLeg(&b, in, replayLeg{
				title:    "leg 4: unauthenticated control (no credentials)",
				expected: ex.Status,
				ex:       ex,
			})
		}
	}
	writeReplayFooter(&b)
	return b.String()
}

// multiLegFunctionReplayScript is the BFLA counterpart:
// admin baseline (opt-in B0LA_ADMIN_AUTH), low-privilege
// run 1 + run 2, unauthenticated control. Same safety
// rules as the object script: env-only credentials,
// state-changing findings auto-replay exactly one
// low-privilege leg.
func multiLegFunctionReplayScript(in Input) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# B0LA-HUNT3R BFLA evidence replay — authorised lab targets only.\n")
	stateChanging := stateChangingReplay(in)
	if stateChanging {
		b.WriteString("# WARNING: this replays a state-changing privileged action.\n")
		b.WriteString("# Use a disposable target object and clean up afterwards.\n")
		b.WriteString("# Only ONE low-privilege leg is auto-replayed.\n")
	} else {
		b.WriteString("# Legs: admin baseline (opt-in), low-privilege run 1 + run 2,\n")
		b.WriteString("# unauthenticated control when captured.\n")
	}
	b.WriteString("# Set B0LA_LOW_PRIV_AUTH to the low-privilege identity's Authorization\n")
	b.WriteString("# header value; optionally set B0LA_ADMIN_AUTH for the admin baseline.\n")
	writeReplayPreamble(&b, "B0LA_LOW_PRIV_AUTH", "B0LA_ADMIN_AUTH")

	legByName := func(prefix string) *FunctionLeg {
		if in.Function == nil {
			return nil
		}
		for i := range in.Function.Legs {
			if strings.HasPrefix(in.Function.Legs[i].Name, prefix) {
				return &in.Function.Legs[i]
			}
		}
		return nil
	}
	if admin := legByName("Admin baseline"); admin != nil && admin.URL != "" {
		adminEx := models.Exchange{Method: admin.Method, URL: admin.URL}
		switch {
		case in.Function.AdminLabel != "" &&
			admin.Identity != in.Function.AdminLabel:
			// Name alone must not route the admin
			// credential: a leg labelled with another
			// identity is not the admin baseline,
			// whatever its name claims.
			b.WriteString("# admin baseline leg not auto-replayed: the leg identity\n")
			b.WriteString("# does not match the admin identity.\n")
		case legExchangeStateChanging(adminEx):
			b.WriteString("# admin baseline leg not auto-replayed: recorded request is not read-only.\n")
		case in.First.Exchange.RequestBody != "":
			// Same rule as the unauthenticated leg: the
			// leg record carries no body, so replaying
			// without it tests a different request —
			// with the admin credential attached.
			b.WriteString("# admin baseline leg not auto-replayed: the leg record\n")
			b.WriteString("# carries no request body to replay faithfully.\n")
		case !sameOriginAsFirst(in.First.Exchange.URL, admin.URL):
			b.WriteString("# admin baseline leg not auto-replayed: its origin differs\n")
			b.WriteString("# from run 1, so the admin credential is not sent there.\n")
		default:
			writeCurlLeg(&b, in, replayLeg{
				title:    "leg 1: admin baseline",
				expected: admin.Status,
				ex:       adminEx,
				authEnv:  "B0LA_ADMIN_AUTH",
				optional: true,
			})
		}
	}
	writeCurlLeg(&b, in, replayLeg{
		title:    "leg 2: low-privilege run 1",
		expected: in.First.Exchange.Status,
		ex:       in.First.Exchange,
		authEnv:  "B0LA_LOW_PRIV_AUTH",
	})
	if in.Second.Exchange.URL != "" {
		if stateChanging || legExchangeStateChanging(in.Second.Exchange) {
			b.WriteString("# leg 3 (low-privilege run 2) not auto-replayed: it would repeat\n")
			b.WriteString("# the state change; it confirmed at capture.\n")
		} else if !sameOriginAsFirst(in.First.Exchange.URL, in.Second.Exchange.URL) {
			b.WriteString("# leg 3 (low-privilege run 2) not auto-replayed: its origin\n")
			b.WriteString("# differs from run 1, so the low-privilege credential is not sent there.\n")
		} else {
			writeCurlLeg(&b, in, replayLeg{
				title:    "leg 3: low-privilege run 2 (reproduction)",
				expected: in.Second.Exchange.Status,
				ex:       in.Second.Exchange,
				authEnv:  "B0LA_LOW_PRIV_AUTH",
			})
		}
	}
	if unauth := legByName("Unauthenticated"); unauth != nil && unauth.URL != "" {
		switch {
		case !unauthenticatedLabel(unauth.Identity):
			b.WriteString("# leg 4 (unauthenticated control) not auto-replayed: the leg\n")
			b.WriteString("# is not labelled as the unauthenticated identity.\n")
		case legExchangeStateChanging(models.Exchange{
			Method: unauth.Method, URL: unauth.URL}):
			b.WriteString("# leg 4 (unauthenticated control) not auto-replayed: recorded\n")
			b.WriteString("# request is not read-only.\n")
		case !sameOriginAsFirst(in.First.Exchange.URL, unauth.URL):
			b.WriteString("# leg 4 (unauthenticated control) not auto-replayed: its\n")
			b.WriteString("# origin differs from run 1.\n")
		case in.First.Exchange.RequestBody != "":
			// The leg record carries no body; replaying
			// without it would test a different request.
			b.WriteString("# leg 4 (unauthenticated control) not auto-replayed: the leg\n")
			b.WriteString("# record carries no request body to replay faithfully.\n")
		default:
			writeCurlLeg(&b, in, replayLeg{
				title:    "leg 4: unauthenticated control (no credentials)",
				expected: unauth.Status,
				ex:       models.Exchange{Method: unauth.Method, URL: unauth.URL},
			})
		}
	}
	writeReplayFooter(&b)
	return b.String()
}
