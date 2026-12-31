// Package identities is the identity engine, part 1: loading
// provisioned test accounts.
//
// Identities come from a local YAML file the operator controls (never
// committed with real credentials — see b0la-hunt3r.example.yaml).
// BOLA testing needs at least two identities: one that owns objects
// and at least one other whose session must NOT be able to reach
// them. The loader validates the file strictly and returns
// models.Identity values; it performs no network I/O.
//
// Config format:
//
//	identities:
//	  - label: alice
//	    role: admin            # optional: admin|user|anonymous
//	    auth_headers:
//	      Authorization: "Bearer <token>"
//	  - label: bob
//	    cookies:
//	      session: "<session-cookie>"
//
// The optional role tag (2026-12-16) declares what the
// provisioned account is supposed to be. Absent means
// "user" (EffectiveRole) and is never enforced, so old
// files behave exactly as before; an unknown role is a
// load error, never silently ignored. When a role IS
// declared, function-level checks refuse before traffic
// if the admin identity is not role admin or the
// low-privilege identity is role admin
// (CheckFunctionRoles) — the operator's labels alone no
// longer have to be trusted blindly.
//
// Each identity must carry non-empty auth material in AuthHeaders
// and/or Cookies; an identity with neither could only ever produce
// anonymous traffic, which would silently corrupt the ownership map.
// That rule is unchanged for role: anonymous — the tag
// describes the account, the synthetic unauthenticated
// leg in the probes is what sends no credentials.
//
// Mirrors b0la_hunt3r/identities.py.
package identities

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// MinIdentities is the minimum number of identities cross-identity
// testing requires.
const MinIdentities = 2

// maxIdentitiesFile bounds the config read: a real
// identities file is a few hundred bytes.
const maxIdentitiesFile = 1 << 20

// IdentityConfigError is returned when an identities file is missing,
// malformed or invalid (Python: IdentityConfigError).
type IdentityConfigError struct {
	Msg string
}

func (e *IdentityConfigError) Error() string { return e.Msg }

func configError(format string, args ...any) *IdentityConfigError {
	return &IdentityConfigError{Msg: fmt.Sprintf(format, args...)}
}

// LoadIdentities loads and validates identities from a YAML file.
//
// Returns the identities in file order. Returns an
// *IdentityConfigError if the file cannot be read or parsed, defines
// fewer than MinIdentities identities, reuses a label, or gives an
// identity no auth material.
func LoadIdentities(path string) ([]models.Identity, error) {
	// Only a regular file: opening a FIFO/device would block
	// or stream forever, and a directory is not a config.
	// Path and OS/YAML error text are scrubbed: a credential
	// pasted into a path component must not echo into logs
	// (review 2026-12-26).
	info, err := os.Stat(path)
	if err != nil {
		return nil, configError("Cannot read identities file %s: %s",
			safePathEcho(path), scrubSecretText(err.Error()))
	}
	if !info.Mode().IsRegular() {
		return nil, configError(
			"Identities file %s is not a regular file; refusing to read it.",
			safePathEcho(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, configError("Cannot read identities file %s: %s",
			safePathEcho(path), scrubSecretText(err.Error()))
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(info, opened) {
		return nil, configError(
			"Identities file %s changed while opening; refusing to read it.",
			safePathEcho(path))
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxIdentitiesFile+1))
	if err != nil {
		return nil, configError("Cannot read identities file %s: %s",
			safePathEcho(path), scrubSecretText(err.Error()))
	}
	if len(raw) > maxIdentitiesFile {
		return nil, configError(
			"Identities file %s is too large (over %d bytes); refusing to parse.",
			safePathEcho(path), maxIdentitiesFile)
	}
	var node yaml.Node
	if err := yaml.Unmarshal(raw, &node); err != nil {
		return nil, configError("Identities file %s is not valid YAML: %s",
			safePathEcho(path), scrubSecretText(err.Error()))
	}
	data, err := nodeToAny(&node)
	if err != nil {
		return nil, configError("Identities file %s is not valid YAML: %s",
			safePathEcho(path), scrubSecretText(err.Error()))
	}
	return ParseIdentities(data)
}

// secretPrefixes are credential shapes that must never echo
// into error output, wherever in the text they appear.
var secretPrefixes = []string{
	"sk-", "sk_live", "sk_test", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
	"xoxa-", "xoxp-", "xoxr-", "xoxs-", "akia", "asia",
	"aiza", "ya29.", "bearer ",
	// Review 2026-12-28: session added this family
	// 2026-12-26; identities never got it, so a
	// whsec_/npm_ secret pasted as a label echoed.
	"whsec_", "npm_", "hf_", "rk_live_", "pypi-",
	"dop_v1_", "xoxe-",
}

// safePathEcho renders a path with credential-shaped
// components redacted, keeping ordinary components readable.
func safePathEcho(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		if part != "" && safeLabel(part) == "{redacted}" {
			parts[i] = "{redacted}"
		}
	}
	return strings.Join(parts, "/")
}

// scrubSecretText redacts credential-shaped tokens from
// error text (OS/YAML errors can carry the path or a config
// fragment verbatim).
func scrubSecretText(s string) string {
	fields := strings.Fields(s)
	for i, f := range fields {
		lower := strings.ToLower(f)
		for _, prefix := range secretPrefixes {
			if strings.Contains(lower, prefix) {
				fields[i] = "{redacted}"
				break
			}
		}
	}
	return strings.Join(fields, " ")
}

// ParseIdentities validates already-parsed YAML data and builds
// Identity values.
func ParseIdentities(data any) ([]models.Identity, error) {
	m, ok := data.(map[any]any)
	if !ok {
		return nil, configError("Identities config must be a mapping with an 'identities' list.")
	}
	// Credential material parked at the top level is not
	// read either (lane L 2026-12-31): a global api_key
	// beside the identities list would be silently
	// ignored while every identity rides without it.
	for _, nameKey := range []string{"name", "key", "field"} {
		if name, ok := m[nameKey].(string); ok &&
			unreadAuthField(normaliseFieldName(name)) {
			return nil, configError(
				"Identities config contains a name/value credential carrier, which the loader does not read; refusing to silently ignore credential material — use 'auth_headers' or 'cookies' on each identity.")
		}
	}
	for key := range m {
		ks, ok := key.(string)
		if !ok || ks == "identities" {
			continue
		}
		if ks == "<<" {
			return nil, configError(
				"Identities config contains a YAML merge key '<<', which the loader does not expand; refusing to silently ignore merged fields — spell the fields out.")
		}
		if unreadAuthField(normaliseFieldName(ks)) {
			return nil, configError(
				"Identities config contains field %q, which the loader does not read; refusing to silently ignore credential material — use 'auth_headers' or 'cookies' on each identity.",
				safeFieldEcho(ks))
		}
	}
	entries, ok := m["identities"].([]any)
	if !ok {
		return nil, configError("Identities config must be a mapping with an 'identities' list.")
	}
	if len(entries) > 256 {
		// Bounded material (wave3 lane B): the
		// distinct-credentials check is pairwise over
		// candidates, and a real provisioning file holds
		// a handful of accounts; thousands of entries is
		// a hostile or corrupted file, not a test matrix.
		return nil, configError(
			"Too many identities (%d, over the 256 cap); refusing a config no cross-identity matrix needs.", len(entries))
	}
	if len(entries) < MinIdentities {
		return nil, configError(
			"At least %d identities are required for cross-identity testing; got %d.",
			MinIdentities, len(entries),
		)
	}
	identities := make([]models.Identity, 0, len(entries))
	seenLabels := make(map[string]bool, len(entries))
	for i, entry := range entries {
		id, err := parseEntry(entry, i, seenLabels)
		if err != nil {
			return nil, err
		}
		identities = append(identities, id)
	}
	if err := checkDistinctCredentials(identities); err != nil {
		return nil, err
	}
	return identities, nil
}

// checkDistinctCredentials refuses identities that are
// one principal wearing two labels (2026-12-19): a
// cross-identity replay between them reaches the
// owner's own data, which the oracle would read as a
// confirmed BOLA. Two shapes are refused: sharing a
// principal credential value (the same token/session
// value under any principal carrier — Authorization,
// a token header, a session cookie; review
// 2026-12-23: keying on the whole pair let the same
// token ride as a header on one label and a cookie on
// the other), and one identity's whole auth material
// being contained in another's (identical sets
// included). Sharing a non-principal header or cookie
// while the principal credential differs — one app
// API key, two sessions — stays allowed. Error text
// names labels only, never credential values.
//
// Containment is exact at any identity count. The
// previous per-pair owner cap (128) could be saturated
// by crafted filler identities so a later contained
// pair was never compared (review 2026-12-23).
// Instead each identity is indexed under one
// representative pair (its then-rarest): a previous
// identity contained in the new one must carry its
// representative pair inside the new set, and a new
// identity contained in a previous one must share its
// own rarest pair with that previous identity, so the
// candidate union of those two indexes cannot miss a
// containment while staying small on shared-app-key
// files (the representative is the unique pair, not
// the shared one).
func checkDistinctCredentials(ids []models.Identity) error {
	principalOwner := make(map[string]int)
	pairOwners := make(map[string][]int)
	repIndex := make(map[string][]int)
	sets := make([]map[string]bool, len(ids))
	emptyPrev := -1
	contained := func(i, j int) error {
		return configError(
			"Identities '%s' and '%s' carry the same auth material (one identity's credentials are contained in the other's); cross-identity testing between them would test one account against itself — provision distinct accounts.",
			safeLabel(ids[i].Label), safeLabel(ids[j].Label))
	}
	for j, id := range ids {
		pairs := canonicalCredentialPairs(id)
		set := make(map[string]bool, len(pairs))
		// Review 2026-12-28: an API key that is an
		// identity's ONLY usable credential is its
		// principal (hasUsableCredential already treats
		// it so); two labels sharing that key, differing
		// only in preference material, are one account.
		// Beside a real session it stays a shared app
		// key and is not principal.
		hasPrincipal := false
		for _, p := range pairs {
			if _, value, ok := principalPair(p); ok && value != "" {
				hasPrincipal = true
				break
			}
		}
		for _, p := range pairs {
			set[p] = true
			name, value, ok := principalPair(p)
			if !ok && !hasPrincipal {
				if parts := strings.SplitN(p, "\x00", 3); len(parts) == 3 &&
					parts[0] == "h" {
					switch strings.NewReplacer("_", "-", ".", "-").Replace(parts[1]) {
					case "x-api-key", "api-key", "apikey", "x-apikey":
						name, value, ok = "API key", parts[2], true
					}
				}
			}
			if ok && value != "" {
				// One identity carrying its own token
				// under two carriers is one principal
				// once, not a duplicate.
				if owner, dup := principalOwner[value]; dup && owner != j {
					return configError(
						"Identities '%s' and '%s' share the same %s credential; cross-identity testing between them would test one account against itself — provision distinct accounts.",
						safeLabel(ids[owner].Label), safeLabel(id.Label), name)
				}
				principalOwner[value] = j
			}
		}
		sets[j] = set
		if len(pairs) == 0 {
			// No material is contained in every other
			// identity: two anonymous legs are one
			// principal, and an empty leg beside a
			// credentialed one proves nothing either.
			if j > 0 {
				return contained(0, j)
			}
			emptyPrev = j
			continue
		}
		if emptyPrev >= 0 {
			return contained(emptyPrev, j)
		}
		candidates := make(map[int]bool)
		rarest := pairs[0]
		for _, p := range pairs {
			for _, i := range repIndex[p] {
				candidates[i] = true
			}
			if len(pairOwners[p]) < len(pairOwners[rarest]) {
				rarest = p
			}
		}
		for _, i := range pairOwners[rarest] {
			candidates[i] = true
		}
		for i := range candidates {
			if subsetOf(sets[i], set) || subsetOf(set, sets[i]) {
				return contained(i, j)
			}
		}
		repIndex[rarest] = append(repIndex[rarest], j)
		for _, p := range pairs {
			pairOwners[p] = append(pairOwners[p], j)
		}
	}
	return nil
}

func subsetOf(a, b map[string]bool) bool {
	if len(a) > len(b) {
		return false
	}
	for p := range a {
		if !b[p] {
			return false
		}
	}
	return true
}

// canonicalCredentialPairs renders an identity's auth
// material as comparable strings: header names folded
// to lower case (HTTP field names are
// case-insensitive), header values whitespace-collapsed
// with the auth scheme folded (schemes are
// case-insensitive, tokens are not), cookie names
// exact (cookie names are case-sensitive). A Cookie
// header expands into its cookie pairs (Lane AI,
// 2026-12-23): "session=X; theme=dark" in a header and
// {session: X} in the cookies map are the same
// material, and pair order/quoting must not disguise a
// shared session. Pairs are deduplicated so material
// spelled twice counts once for containment.
//
// Review 2026-12-23 spellings folded the same way:
// a token under any token scheme (Bearer/Token/JWT)
// or bare in Authorization is the same credential; a
// cookie-map value pasted with a Set-Cookie attribute
// tail ("X; Path=/"), quoted, percent-encoded, or
// carrying bytes Go's cookie writer strips ('"', '\',
// non-ASCII) is the same session value X once sent.
func canonicalCredentialPairs(id models.Identity) []string {
	seen := make(map[string]bool)
	pairs := make([]string, 0, len(id.AuthHeaders)+len(id.Cookies))
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			pairs = append(pairs, p)
		}
	}
	for name, value := range id.AuthHeaders {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "cookie" || lower == "cookie2" {
			if expanded := cookieHeaderPairs(value); len(expanded) > 0 {
				for _, p := range expanded {
					add(p)
				}
				continue
			}
			// No parseable name=value pair: a server
			// sees no session cookie, so this carries
			// no principal (review 2026-12-29) — the
			// raw garbage must not count as one.
			add("h\x00" + lower + "\x00")
			continue
		}
		v := strings.Join(strings.Fields(value), " ")
		if lower == "authorization" || lower == "proxy-authorization" {
			v = canonicalAuthValue(v)
		} else if principalHeaderName(lower) {
			v = canonicalTokenValue(v)
		}
		add("h\x00" + lower + "\x00" + v)
	}
	for name, value := range id.Cookies {
		add(cookiePair(strings.TrimSpace(name), value))
	}
	return pairs
}

// cookiePair renders one canonical cookie pair. The
// name keeps its exact case for preference cookies;
// principal cookie names fold case, because the
// loader already refuses case-variant duplicates
// inside one identity and a "Session" vs "session"
// spelling across labels must not disguise one
// session value (review 2026-12-23).
func cookiePair(name, value string) string {
	if principalCookieName(name) {
		name = strings.ToLower(name)
	}
	return "c\x00" + name + "\x00" + canonicalCookieValue(value)
}

// jwtPrincipal reduces a JWT to the principal it names:
// issuer + subject. Two tokens for one account differ in
// signature and expiry on every refresh, so comparing
// whole tokens loaded one account as two identities and
// a cross-identity replay between them would read the
// owner's own data as a confirmed BOLA (wave3 lane B;
// Basic/Digest already reduce to their username). Only
// the standard sub claim counts; a token without one
// keeps its whole-token comparison.
func jwtPrincipal(v string) (string, bool) {
	parts := strings.Split(v, ".")
	if len(parts) != 3 || len(v) > 8192 {
		return "", false
	}
	payload := parts[1]
	if payload == "" {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(
			payload + strings.Repeat("=", (4-len(payload)%4)%4))
		if err != nil {
			return "", false
		}
	}
	var claims map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if dec.Decode(&claims) != nil {
		return "", false
	}
	// sub is a string in OIDC, but some issuers emit a
	// numeric subject; it names the same principal.
	sub := ""
	switch v := claims["sub"].(type) {
	case string:
		sub = v
	case json.Number:
		sub = v.String()
	}
	if strings.TrimSpace(sub) == "" {
		return "", false
	}
	iss, _ := claims["iss"].(string)
	return "jwt\x00" + strings.TrimSpace(iss) + "\x00" + strings.TrimSpace(sub), true
}

// canonicalAuthValue reduces an Authorization value
// to the credential it carries: a token scheme
// (Bearer/Token/JWT/API-Key) or a bare token is the
// token alone, Basic is its base64 credential, a
// scheme word alone carries nothing (""), and any
// other shape (Digest parameters) keeps the whole
// whitespace-collapsed value with the scheme folded.
func canonicalAuthValue(v string) string {
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return ""
	}
	scheme := strings.ToLower(fields[0])
	switch scheme {
	case "bearer", "token", "jwt", "apikey", "api-key":
		if len(fields) == 1 {
			return ""
		}
		tok := trimTokenPadding(strings.Trim(fields[1], "\"'"))
		if principal, ok := jwtPrincipal(tok); ok {
			return principal
		}
		return tok
	case "basic":
		if len(fields) == 1 {
			return ""
		}
		// Review 2026-12-28: Basic names its principal.
		// The same username with a rotated password is
		// one account, not two identities; comparing
		// the whole base64 blob let alice:pass1 and
		// alice:pass2 load as distinct principals.
		blob := strings.Trim(fields[1], "\"'")
		if raw, err := base64.StdEncoding.DecodeString(
			blob + strings.Repeat("=", (4-len(blob)%4)%4)); err == nil {
			if user, _, found := strings.Cut(string(raw), ":"); found && user != "" {
				// DOMAIN\\alice and alice are one account
				// on Windows-auth stacks (wave3 lane B).
				if i := strings.LastIndex(user, "\\"); i >= 0 {
					user = user[i+1:]
				}
				return "basic\x00" + strings.ToLower(user)
			}
		}
		// Malformed Basic (undecodable, or no colon)
		// carries no principal a server would accept
		// (review 2026-12-29).
		return ""
	case "digest":
		// Same for Digest: username names the principal;
		// nonce/response rotate per request. No username
		// param is no principal.
		if user, ok := digestUsername(v); ok {
			return "digest\x00" + strings.ToLower(user)
		}
		return ""
	}
	if len(fields) == 1 {
		tok := trimTokenPadding(strings.Trim(fields[0], "\"'"))
		if principal, ok := jwtPrincipal(tok); ok {
			return principal
		}
		return tok
	}
	return scheme + " " + strings.Join(fields[1:], " ")
}

// digestUsername extracts the username auth-param from
// a Digest parameter list, parsing params properly
// (review 2026-12-29): taking the first "username="
// substring let a uri="/x?username=fake" param hide the
// real principal behind it. Quoted strings may carry
// commas and escaped quotes; param order is free.
func digestUsername(v string) (string, bool) {
	rest := strings.TrimSpace(v)
	if i := strings.IndexAny(rest, " \t"); i >= 0 {
		rest = rest[i+1:] // drop the scheme word
	} else {
		return "", false
	}
	for len(rest) > 0 {
		rest = strings.TrimLeft(rest, " \t,")
		if rest == "" {
			break
		}
		eq := strings.Index(rest, "=")
		if eq < 0 {
			return "", false
		}
		name := strings.ToLower(strings.TrimSpace(rest[:eq]))
		rest = strings.TrimLeft(rest[eq+1:], " \t")
		var value string
		if strings.HasPrefix(rest, "\"") {
			var b strings.Builder
			i := 1
			closed := false
			for ; i < len(rest); i++ {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
					b.WriteByte(rest[i])
					continue
				}
				if rest[i] == '"' {
					closed = true
					break
				}
				b.WriteByte(rest[i])
			}
			if !closed {
				return "", false
			}
			value = b.String()
			rest = rest[i+1:]
		} else {
			end := strings.Index(rest, ",")
			if end < 0 {
				end = len(rest)
			}
			value = strings.TrimSpace(rest[:end])
			rest = rest[end:]
		}
		if name == "username" {
			return value, value != ""
		}
	}
	return "", false
}

// canonicalTokenValue does the same reduction for a
// token header, whose value may or may not carry a
// Bearer-style scheme prefix.
func canonicalTokenValue(v string) string {
	fields := strings.Fields(v)
	if len(fields) >= 1 {
		switch strings.ToLower(fields[0]) {
		case "bearer", "token", "jwt":
			// Scheme alone carries nothing, exactly as
			// in Authorization (review 2026-12-29).
			if len(fields) == 1 {
				return ""
			}
			tok := trimTokenPadding(strings.Trim(fields[1], "\"'"))
			if principal, ok := jwtPrincipal(tok); ok {
				return principal
			}
			return tok
		}
	}
	tok := trimTokenPadding(strings.Trim(v, "\"'"))
	if principal, ok := jwtPrincipal(tok); ok {
		return principal
	}
	return tok
}

// trimTokenPadding drops base64 padding: a JWT or
// Basic credential with and without its trailing '='
// padding is the same credential.
func trimTokenPadding(v string) string {
	return strings.TrimRight(v, "=")
}

// canonicalCookieValue renders a cookie value as the
// session value it sends: a recognised Set-Cookie
// attribute tail is dropped, quoting is removed, one
// percent-decoding pass is applied, and bytes Go's
// cookie writer strips ('"', '\', ';', control and
// non-ASCII bytes) are removed — so spellings that
// ride as the same value compare equal.
func canonicalCookieValue(value string) string {
	v := strings.TrimSpace(value)
	if head, tail, ok := strings.Cut(v, ";"); ok && cookieAttrTail(tail) {
		v = strings.TrimSpace(head)
	}
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	// Bounded multi-layer decode (wave3 lane B): a
	// double-encoded session value is the same session
	// to a decode-then-read stack, exactly as the
	// single-encoded spelling already folded.
	for i := 0; i < 3; i++ {
		decoded, err := url.PathUnescape(v)
		if err != nil || decoded == v {
			break
		}
		v = decoded
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == ';' {
			continue
		}
		b.WriteByte(c)
	}
	out := trimTokenPadding(strings.TrimSpace(b.String()))
	if principal, ok := jwtPrincipal(out); ok {
		return principal
	}
	return out
}

// cookieAttrTail reports whether every ';'-separated
// part of tail is a recognised cookie attribute.
func cookieAttrTail(tail string) bool {
	for _, part := range strings.Split(tail, ";") {
		attr := strings.ToLower(strings.TrimSpace(part))
		if attr == "" {
			continue
		}
		name, _, _ := strings.Cut(attr, "=")
		switch strings.TrimSpace(name) {
		case "path", "domain", "expires", "max-age",
			"samesite", "secure", "httponly", "partitioned":
		default:
			return false
		}
	}
	return true
}

// cookieHeaderPairs expands a Cookie header value into
// canonical cookie pairs, unquoting values. A part
// without '=' is not a cookie pair and is skipped; if
// nothing parses the caller falls back to treating the
// whole header as one principal pair. A '$'-prefixed
// name (RFC 2109 spelling) is the same cookie.
func cookieHeaderPairs(value string) []string {
	var pairs []string
	for _, part := range strings.Split(value, ";") {
		name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		name = strings.TrimPrefix(strings.TrimSpace(name), "$")
		if !ok || name == "" {
			continue
		}
		pairs = append(pairs, cookiePair(name, val))
	}
	return pairs
}

// principalPair reports whether a canonical pair is
// principal-bearing — material that by itself says
// which account this is — returning its display name
// and the credential value that identifies the
// principal. Sharing that value across two labels is
// one principal even when the carrier differs (Lane
// AI: same session cookie, different preference
// cookie; review 2026-12-23: same token as a header
// on one label and a cookie on the other). Session-
// named cookies and token headers count; a shared app
// API key or preference cookie does not.
func principalPair(p string) (string, string, bool) {
	parts := strings.SplitN(p, "\x00", 3)
	if len(parts) != 3 {
		return "", "", false
	}
	switch parts[0] {
	case "h":
		if principalHeaderName(parts[1]) {
			name := safeLabel(parts[1])
			switch parts[1] {
			case "authorization":
				name = "Authorization"
			case "proxy-authorization":
				name = "Proxy-Authorization"
			case "cookie", "cookie2":
				name = "Cookie"
			}
			return name, parts[2], true
		}
	case "c":
		if principalCookieName(parts[1]) {
			return "session cookie '" + safeLabel(parts[1]) + "'", parts[2], true
		}
	}
	return "", "", false
}

// principalHeaderName reports whether a header name
// (already lower-cased) carries a principal
// credential. Underscore spellings fold to hyphens
// (proxies and CGI stacks rewrite them), and any
// *-token header counts except CSRF tokens, which
// are per-form material, not identity. An API-key
// header deliberately does not count: one app key
// shared by two sessions stays allowed.
func principalHeaderName(lower string) bool {
	name := strings.NewReplacer("_", "-", ".", "-").Replace(lower)
	if strings.Contains(name, "csrf") || strings.Contains(name, "xsrf") {
		return false
	}
	switch name {
	case "authorization", "proxy-authorization",
		"cookie", "cookie2", "token", "auth", "jwt",
		"bearer", "x-auth", "x-jwt", "x-session",
		"x-session-id", "session", "session-id",
		"sid", "access", "refresh",
		// Identity-assertion and API-key headers carry
		// the principal too (review 2026-12-27).
		"x-user-id", "x-userid", "x-forwarded-user",
		"x-remote-user", "x-on-behalf-of", "x-impersonate",
		"x-auth-token",
		// Review 2026-12-28 second pass: the bare
		// assertion spellings named the same principal
		// without the x- prefix.
		"user-id", "userid", "x-user", "remote-user",
		"forwarded-user", "account-id", "x-account-id",
		// Assertion spellings naming the same principal
		// (lane L 2026-12-31).
		"x-impersonate-user", "impersonate-user",
		"x-authenticated-user", "authenticated-user",
		"x-actor-id", "actor-id",
		"x-principal-id", "principal-id",
		"x-subject-id", "subject-id", "on-behalf-of",
		"x-switch-user", "switch-user", "x-act-as", "act-as":
		return true
	}
	return strings.HasSuffix(name, "-token") ||
		strings.HasSuffix(name, "-session") ||
		strings.HasSuffix(name, "-auth") ||
		strings.HasSuffix(name, "-sid")
}

// principalCookieName reports whether a cookie name is
// a session/principal cookie rather than a preference.
// Name matching folds case for detection only; the
// canonical pair keeps the exact name for preference
// cookies. CSRF cookies are excluded: they guard
// forms, they do not name the account, and a shared
// CSRF cookie beside distinct sessions is legitimate.
func principalCookieName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	lower = strings.TrimPrefix(lower, "__host-")
	lower = strings.TrimPrefix(lower, "__secure-")
	if strings.Contains(lower, "csrf") || strings.Contains(lower, "xsrf") {
		return false
	}
	// Metadata about a credential is not the
	// credential: token_type=Bearer or an auth hint
	// shared beside distinct sessions is legitimate.
	// Metadata exclusion only as an exact suffix
	// (review 2026-12-27): session_hint carrying the
	// real session must stay principal.
	for _, meta := range []string{
		"_type", "-type", "_hint", "-hint", "_expiry",
		"_expires", "_scope", "_issuer", "_audience",
		"_algorithm",
	} {
		if strings.HasSuffix(lower, meta) &&
			!strings.Contains(lower, "session") {
			return false
		}
	}
	if strings.Contains(lower, "session") ||
		strings.Contains(lower, "token") ||
		strings.Contains(lower, "jwt") ||
		strings.Contains(lower, "remember") ||
		strings.Contains(lower, "logged-in") ||
		strings.Contains(lower, "logged_in") ||
		strings.Contains(lower, "loggedin") {
		return true
	}
	if strings.HasPrefix(lower, "auth") ||
		strings.HasSuffix(lower, "auth") ||
		strings.Contains(lower, "_auth") ||
		strings.Contains(lower, "-auth") ||
		strings.Contains(lower, ".auth") {
		return true
	}
	switch lower {
	case "sid", "sess", "phpsessid", "jsessionid",
		"connect.sid", "login", "sso", "saml", "oidc",
		"access", "refresh", "bearer",
		// Review 2026-12-28 second pass: the ASP.NET
		// auth cookies carry no session/token word.
		".aspnetcore.cookies", ".aspnet.applicationcookie",
		// Review 2026-12-29: cookie-session / koa-session
		// defaults carry no session/token word either.
		"express:sess", "koa:sess",
		// Unsigned identity-assertion cookies (lane L
		// wave 11).
		"user_id", "userid", "user-id", "account_id",
		"accountid", "actor_id", "principal_id":
		return true
	}
	return strings.HasSuffix(lower, ".sid") ||
		strings.HasSuffix(lower, "_sid") ||
		strings.HasSuffix(lower, "-sid") ||
		strings.HasSuffix(lower, ":sess")
}

func parseEntry(entry any, index int, seenLabels map[string]bool) (models.Identity, error) {
	where := fmt.Sprintf("identities[%d]", index)
	m, ok := entry.(map[any]any)
	if !ok {
		return models.Identity{}, configError("%s must be a mapping with a 'label'.", where)
	}
	label, _ := m["label"].(string)
	// Normalise surrounding whitespace so "alice" and
	// " alice " cannot become two distinct identities
	// that look identical in reports.
	label = strings.TrimSpace(label)
	if label == "" {
		return models.Identity{}, configError("%s has a missing or empty 'label'.", where)
	}
	if len(label) > 256 {
		return models.Identity{}, configError("%s label is too long (over 256 bytes); refusing a label that would bloat every report and error that names it.", where)
	}
	for _, r := range label {
		// Combining marks (NFD spellings, variation
		// selectors), non-ASCII spaces and fullwidth
		// forms render identically to another label
		// while comparing unequal byte-wise — the same
		// report-versus-reality gap as controls/format
		// characters, so they are refused the same way.
		// Precomposed unicode labels stay allowed.
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) ||
			(r != ' ' && unicode.Is(unicode.Zs, r)) ||
			(r >= '\uff01' && r <= '\uff5e') ||
			// Mathematical alphanumeric and enclosed
			// alphanumerics render as plain letters
			// (review 2026-12-23: a bold-math spelling
			// of another label printed as that label).
			(r >= '\U0001d400' && r <= '\U0001d7ff') ||
			(r >= '\u2460' && r <= '\u24ff') ||
			// Squared/negative/parenthesised/regional
			// letterforms and ligatures (review
			// 2026-12-26: a squared-A spelling loaded
			// as a twin of "alice", an ff ligature as
			// a twin of "aff").
			(r >= '\U0001f110' && r <= '\U0001f12e') ||
			(r >= '\U0001f130' && r <= '\U0001f149') ||
			(r >= '\U0001f150' && r <= '\U0001f169') ||
			(r >= '\U0001f170' && r <= '\U0001f189') ||
			(r >= '\U0001f1e6' && r <= '\U0001f1ff') ||
			(r >= '\ufb00' && r <= '\ufb06') {
			return models.Identity{}, configError(
				"%s label contains control, format or visually ambiguous characters; refusing a label that would look different in reports than it acts.", where)
		}
	}
	seenKey := labelKey(label)
	if seenLabels[seenKey] {
		return models.Identity{}, configError("Duplicate identity label '%s' in %s.", safeLabel(label), where)
	}
	seenLabels[seenKey] = true

	role, err := parseRole(m, where, label)
	if err != nil {
		return models.Identity{}, err
	}
	authHeaders, err := parseStrMap(m["auth_headers"], where+".auth_headers", true)
	if err != nil {
		return models.Identity{}, err
	}
	cookies, err := parseStrMap(m["cookies"], where+".cookies", false)
	if err != nil {
		return models.Identity{}, err
	}
	id := models.Identity{Label: label, Role: role, AuthHeaders: authHeaders, Cookies: cookies}
	if !hasUsableCredential(id) {
		// Material that carries no credential — an
		// Authorization scheme word alone, an empty
		// session cookie — is anonymous traffic
		// wearing a label (review 2026-12-23).
		return models.Identity{}, configError(
			"Identity '%s' has no auth material: set non-empty 'auth_headers' and/or 'cookies'.",
			safeLabel(label),
		)
	}
	if emptyPrincipal(id) {
		return models.Identity{}, configError(
			"Identity '%s' carries an empty credential value (a scheme word or empty session cookie); refusing material that would ride as anonymous.",
			safeLabel(label),
		)
	}
	if err := checkTypoFields(m, where); err != nil {
		return models.Identity{}, err
	}
	return id, nil
}

// emptyPrincipal reports whether a principal-bearing
// pair carries no credential value.
func emptyPrincipal(id models.Identity) bool {
	for _, p := range canonicalCredentialPairs(id) {
		if _, value, ok := principalPair(p); ok && value == "" {
			return true
		}
	}
	return false
}

// hasUsableCredential reports whether a principal-
// bearing pair carries a non-empty value. Preference
// material alone (theme cookie, User-Agent) is
// anonymous traffic wearing a label (review 2026-12-27).
func hasUsableCredential(id models.Identity) bool {
	for _, p := range canonicalCredentialPairs(id) {
		if _, value, ok := principalPair(p); ok &&
			strings.TrimSpace(value) != "" {
			return true
		}
		// An API-key header alone can be the credential
		// (per-user keys); shared app keys beside a
		// session stay non-principal for distinctness.
		parts := strings.SplitN(p, "\x00", 3)
		if len(parts) == 3 && parts[0] == "h" &&
			strings.TrimSpace(parts[2]) != "" {
			switch strings.NewReplacer("_", "-", ".", "-").Replace(parts[1]) {
			case "x-api-key", "api-key", "apikey", "x-apikey":
				return true
			}
		}
	}
	return false
}

// parseRole reads the optional role tag. Absent returns
// "" (undeclared; EffectiveRole defaults it to user).
// A present role must be a string naming admin, user or
// anonymous (case/space tolerant, stored normalised);
// anything else — unknown word, empty, non-string — is
// a load error, because a mistyped role that was
// silently dropped would disable the very enforcement
// the operator asked for.
func parseRole(m map[any]any, where, label string) (string, error) {
	raw, present := m["role"]
	if !present {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", configError(
			"Identity '%s' has a non-string 'role' in %s; want admin, user or anonymous.",
			safeLabel(label), where)
	}
	role := strings.ToLower(strings.TrimSpace(s))
	if !models.ValidRole(role) {
		// The rejected value is not echoed: a token
		// pasted into the role slot must not land in
		// error output or logs.
		return "", configError(
			"Identity '%s' has unknown role in %s; want admin, user or anonymous (or omit 'role').",
			safeLabel(label), where)
	}
	return role, nil
}

// CheckFunctionRoles enforces declared roles for a
// function-level (BFLA) probe: the admin baseline
// identity must not be declared non-admin, and the
// low-privilege identity must not be declared admin.
// Undeclared roles are not enforced — files written
// before role tags existed keep working, with the
// operator's --admin/--as designation trusted as
// before. Callers run this before any traffic.
func CheckFunctionRoles(admin, low models.Identity) error {
	// Do not trust that callers built identities
	// through the loader: normalise declared roles the
	// same way parseRole does, refuse unknown declared
	// roles on either side (a low identity declared
	// "ADMIN", " admin " or an unrecognised word must
	// not slip past), and refuse the same identity on
	// both sides. Labels are folded before echoing so a
	// hostile label cannot forge log lines; role values
	// are never echoed.
	adminRole := strings.ToLower(strings.TrimSpace(admin.Role))
	lowRole := strings.ToLower(strings.TrimSpace(low.Role))
	if adminRole != "" && !models.ValidRole(adminRole) {
		return configError(
			"admin identity '%s' has an unknown declared role; refusing before traffic (fix the role tag or pick the admin identity)",
			safeLabel(admin.Label))
	}
	if lowRole != "" && !models.ValidRole(lowRole) {
		return configError(
			"low-privilege identity '%s' has an unknown declared role; refusing before traffic (fix the role tag or pick a non-admin identity)",
			safeLabel(low.Label))
	}
	if a, l := labelKey(admin.Label), labelKey(low.Label); a == "" || l == "" || a == l {
		return configError(
			"admin and low-privilege identities are the same identity '%s'; a function-level check of an account against itself proves nothing, refusing before traffic",
			safeLabel(admin.Label))
	}
	// A material-less side is an anonymous leg, not
	// the provisioned account its label claims
	// (review 2026-12-23: two empty hand-built
	// identities passed every check above).
	for _, side := range []struct {
		role string
		id   models.Identity
	}{{"admin", admin}, {"low-privilege", low}} {
		if len(side.id.AuthHeaders) > 128 || len(side.id.Cookies) > 128 {
			return configError(
				"%s identity '%s' carries oversized credential material; refusing before traffic", side.role, safeLabel(side.id.Label))
		}
		if !hasUsableCredential(side.id) || emptyPrincipal(side.id) {
			return configError(
				"%s identity '%s' carries no usable credential; refusing before traffic (provision a real account for this side)",
				side.role, safeLabel(side.id.Label))
		}
	}
	// Same principal under different labels proves
	// nothing either (Lane AI): hand-built identities
	// bypass the loader's distinct-credentials check,
	// so run it here on the pair.
	if err := checkDistinctCredentials([]models.Identity{admin, low}); err != nil {
		return err
	}
	if adminRole != "" && adminRole != models.RoleAdmin {
		return configError(
			"admin identity '%s' is declared a non-admin role, not \"admin\"; refusing before traffic (fix the role tag or pick the admin identity)",
			safeLabel(admin.Label))
	}
	if lowRole == models.RoleAdmin {
		return configError(
			"low-privilege identity '%s' is declared role \"admin\"; a function-level check against an admin proves nothing, refusing before traffic (fix the role tag or pick a non-admin identity)",
			safeLabel(low.Label))
	}
	return nil
}

// labelKey is the duplicate-detection form of a label:
// case folded, whitespace runs collapsed ("alice bob"
// and "alice  bob" are one label in a report), and
// Cyrillic/Greek homoglyphs folded to the Latin letters
// they render as (Lane AI: "\u0430lice" with a Cyrillic
// а printed as "alice" while comparing unequal).
// Genuinely distinct unicode labels stay distinct.
func labelKey(label string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(label) {
		if expanded, ok := ligatureFold[r]; ok {
			b.WriteString(expanded)
			continue
		}
		if latin, ok := homoglyphFold[r]; ok {
			r = latin
		} else if base, ok := accentFoldLabel[r]; ok {
			// alicé and alice are one label to replay's
			// normalizeLabel and the GraphQL inventory;
			// loading both provisioned a pair no replay
			// could ever run (wave3 lane B).
			r = base
		} else {
			r = foldLabelRune(r)
		}
		b.WriteRune(r)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// accentFoldLabel folds precomposed accented Latin
// letters to their base letter for labelKey.
var accentFoldLabel = func() map[rune]rune {
	m := map[rune]rune{}
	for _, group := range []string{
		"àáâãäåāăąǎȁȃạảấầẩẫậắằẳẵặa", "ÀÁÂÃÄÅĀĂĄǍȀȂẠẢẤẦẨẪẬẮẰẲẴẶA",
		"çćĉċčc", "ÇĆĈĊČC", "ďđd", "ĎĐD",
		"èéêëēĕėęěȅȇẹẻẽếềểễệe", "ÈÉÊËĒĔĖĘĚȄȆẸẺẼẾỀỂỄỆE",
		"ĝğġģg", "ĜĞĠĢG", "ĥħh", "ĤĦH",
		"ìíîïĩīĭįıǐȉȋịỉi", "ÌÍÎÏĨĪĬĮİǏȈȊỊỈI",
		"ĵj", "ĴJ", "ķk", "ĶK", "ĺļľŀłl", "ĹĻĽĿŁL",
		"ñńņňn", "ÑŃŅŇN",
		"òóôõöøōŏőǒȍȏọỏốồổỗộớờởỡợo", "ÒÓÔÕÖØŌŎŐǑȍȏỌỎỐỒỔỖỘỚỜỞỠỢO",
		"ŕŗřr", "ŔŖŘR", "śŝşšșs", "ŚŜŞŠȘS",
		"ţťŧțt", "ŢŤŦȚT",
		"ùúûüũūŭůűųǔȕȗụủứừửữựu", "ÙÚÛÜŨŪŬŮŰŲǓȔȖỤỦỨỪỬỮỰU",
		"ýÿŷy", "ÝŶŸY", "źżžz", "ŹŻŽZ",
	} {
		runes := []rune(group)
		base := runes[len(runes)-1]
		for _, r := range runes[:len(runes)-1] {
			m[r] = base
		}
	}
	return m
}()

var ligatureFold = map[rune]string{
	'\ufb00': "ff", '\ufb01': "fi", '\ufb02': "fl",
	'\ufb03': "ffi", '\ufb04': "ffl", '\ufb05': "st",
	'\ufb06': "st",
}

// foldLabelRune folds styled-letter spellings that
// render as plain ASCII letters (review 2026-12-23):
// fullwidth, mathematical alphanumeric blocks,
// enclosed alphanumerics, and small-cap / letterlike
// forms. The loader refuses the styled blocks in a
// file label; this fold keeps hand-built labels
// honest in CheckFunctionRoles too.
func foldLabelRune(r rune) rune {
	switch {
	case r >= '\uff01' && r <= '\uff5e': // fullwidth
		return unicode.ToLower(r - 0xfee0)
	case r >= '\u24b6' && r <= '\u24cf': // circled A-Z
		return 'a' + (r - '\u24b6')
	case r >= '\u24d0' && r <= '\u24e9': // circled a-z
		return 'a' + (r - '\u24d0')
	case r >= '\u249c' && r <= '\u24b5': // parenthesised a-z
		return 'a' + (r - '\u249c')
	case r >= '\U0001f110' && r <= '\U0001f129': // parenthesised A-Z
		return 'a' + (r - '\U0001f110')
	case r >= '\U0001f130' && r <= '\U0001f149': // squared A-Z
		return 'a' + (r - '\U0001f130')
	case r >= '\U0001f150' && r <= '\U0001f169': // negative circled A-Z
		return 'a' + (r - '\U0001f150')
	case r >= '\U0001f170' && r <= '\U0001f189': // negative squared A-Z
		return 'a' + (r - '\U0001f170')
	case r >= '\U0001f1e6' && r <= '\U0001f1ff': // regional indicators
		return 'a' + (r - '\U0001f1e6')
	case r >= '\U0001d400' && r <= '\U0001d6a5':
		// Thirteen mathematical letter blocks of 52
		// (A-Z then a-z); holes in the script blocks
		// are unassigned code points, never letters.
		off := (r - '\U0001d400') % 52
		if off < 26 {
			return 'a' + off
		}
		return 'a' + (off - 26)
	case r >= '\U0001d7ce' && r <= '\U0001d7ff':
		// Mathematical digit blocks of ten.
		return '0' + (r-'\U0001d7ce')%10
	}
	if latin, ok := smallCapFold[r]; ok {
		return latin
	}
	return r
}

var smallCapFold = map[rune]rune{
	'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c',
	'\u1d05': 'd', '\u1d07': 'e', '\ua730': 'f',
	'\u0262': 'g', '\u029c': 'h', '\u026a': 'i',
	'\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l',
	'\u1d0d': 'm', '\u0274': 'n', '\u1d0f': 'o',
	'\u1d18': 'p', '\u0280': 'r', '\ua731': 's',
	'\u1d1b': 't', '\u1d1c': 'u', '\u1d20': 'v',
	'\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z',
	'\u017f': 's', // long s
	'\u0131': 'i', // dotless i
	'\u2113': 'l', // script small l
	'\u212e': 'e', // estimated symbol
	'\u2102': 'c', '\u210d': 'h', '\u2115': 'n',
	'\u2119': 'p', '\u211a': 'q', '\u211d': 'r',
	'\u2124': 'z', '\u212a': 'k', '\u212b': 'a',
	'\u2126': 'o', // ohm sign
}

// homoglyphFold maps lookalike Cyrillic and Greek
// letters to the Latin letter they render as.
var homoglyphFold = map[rune]rune{
	// Cyrillic.
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c',
	'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's',
	'һ': 'h', 'ԁ': 'd', 'к': 'k', 'м': 'm', 'н': 'h',
	'т': 't', 'в': 'b', 'А': 'a', 'В': 'b', 'Е': 'e',
	'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p',
	'С': 'c', 'Т': 't', 'Х': 'x', 'І': 'i', 'Ј': 'j',
	'Ѕ': 's',
	// Greek.
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v',
	'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
	'ω': 'w', 'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Η': 'h',
	'Ι': 'i', 'Κ': 'k', 'Μ': 'm', 'Ν': 'n', 'Ο': 'o',
	'Ρ': 'p', 'Τ': 't', 'Χ': 'x', 'Ζ': 'z',
	// Armenian lookalikes (review 2026-12-26).
	'օ': 'o', 'ո': 'n', 'ս': 'u',
}

// safeLabel folds control/format characters to spaces
// so an unvalidated label cannot forge log lines or
// terminal escapes when echoed in an error. A
// credential-shaped label (provider prefix, JWT shape,
// email, long token-shaped run) is redacted whole
// (2026-12-25): a secret pasted into the label slot
// must not land in error output or logs.
func safeLabel(label string) string {
	label = strings.TrimSpace(label)
	if label == "" {
		return label
	}
	lower := strings.ToLower(label)
	// Anywhere, not just at the start: "alice ghp_..." is a
	// secret in the label slot too (review 2026-12-26).
	for _, prefix := range secretPrefixes {
		if strings.Contains(lower, prefix) {
			return "{redacted}"
		}
	}
	for _, field := range strings.Fields(label) {
		if strings.Count(field, ".") == 2 && len(field) >= 24 {
			return "{redacted}" // JWT-shaped field
		}
		if len(field) >= 20 {
			var letter, digit, separator bool
			for _, r := range field {
				switch {
				case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
					letter = true
				case r >= '0' && r <= '9':
					digit = true
				default:
					separator = true
				}
			}
			if letter && digit && !separator {
				return "{redacted}"
			}
		}
	}
	if strings.Contains(label, "@") ||
		strings.Count(label, ".") == 2 &&
			!strings.ContainsAny(label, " \t") && len(label) >= 24 {
		return "{redacted}"
	}
	if len(label) > 64 {
		return "{redacted}"
	}
	// Long separator-free letter+digit run: token-shaped.
	if len(label) >= 20 {
		var letter, digit, separator bool
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
				letter = true
			case r >= '0' && r <= '9':
				digit = true
			default:
				separator = true
			}
		}
		if letter && digit && !separator {
			return "{redacted}"
		}
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, label)
}

// safeFieldEcho renders a config field/header/cookie
// name for an error: a plausible short name prints, a
// long or credential-shaped one (a secret pasted into
// name position, e.g. "token_<secret>") is redacted
// (2026-12-25).
func safeFieldEcho(name string) string {
	if len(name) > 32 || safeLabel(name) == "{redacted}" {
		return "{redacted}"
	}
	// A credential word carrying a long suffix is a
	// secret in name position ("token_<secret>"), not a
	// field name worth printing.
	lower := strings.ToLower(name)
	for _, word := range []string{
		"token", "secret", "password", "passwd", "apikey",
		"credential", "session", "auth",
	} {
		if strings.Contains(lower, word) && len(name) > len(word)+8 {
			return "{redacted}"
		}
	}
	return name
}

// parseStrMap coerces a YAML mapping to map[string]string; absent
// means empty.
func parseStrMap(value any, where string, headers bool) (map[string]string, error) {
	result := make(map[string]string)
	if value == nil {
		return result, nil
	}
	m, ok := value.(map[any]any)
	if !ok {
		return nil, configError("%s must be a mapping of name to value.", where)
	}
	if len(m) > 128 {
		return nil, configError("%s has too many entries (over the 128 cap); refusing unbounded credential material.", where)
	}
	seen := make(map[string]bool, len(m))
	for key, val := range m {
		ks, ok := key.(string)
		if !ok || strings.TrimSpace(ks) == "" {
			return nil, configError("%s contains an empty or non-string name.", where)
		}
		ks = strings.TrimSpace(ks)
		if !validCredentialName(ks, headers) {
			return nil, configError(
				"%s contains an invalid %s name; refusing a name that could smuggle extra material.",
				where, map[bool]string{true: "header", false: "cookie"}[headers])
		}
		if seen[strings.ToLower(ks)] {
			return nil, configError(
				"%s contains duplicate name '%s' in different cases; only one would ride, nondeterministically.",
				where, safeFieldEcho(ks))
		}
		seen[strings.ToLower(ks)] = true
		vs, ok := val.(string)
		if ok && len(vs) > 16384 {
			return nil, configError("%s['%s'] is too large (over the 16384-byte cap); refusing unbounded credential material.", where, safeFieldEcho(ks))
		}
		if !ok || strings.TrimSpace(vs) == "" {
			return nil, configError("%s['%s'] must be a non-empty string.", where, safeFieldEcho(ks))
		}
		if credentialValueSmuggles(vs, headers) {
			return nil, configError(
				"%s['%s'] contains characters that would smuggle extra %s; refusing.",
				where, safeFieldEcho(ks), map[bool]string{true: "headers", false: "cookies"}[headers])
		}
		result[ks] = vs
	}
	return result, nil
}

// credentialValueSmuggles reports whether a credential
// value carries characters that change what actually
// rides versus what was configured (Lane AI,
// 2026-12-23): control or format characters anywhere
// (an escape in a header value, a bidi override in a
// cookie), and in a cookie value a ';' that starts
// another cookie pair — Go's cookie writer strips the
// separator, so "fake; admin=1" would send different
// material than configured. A ';' tail of recognised
// cookie attributes ("value; Path=/") is the pasted
// Set-Cookie shape operators already use and stays
// allowed.
func credentialValueSmuggles(vs string, headers bool) bool {
	for _, r := range vs {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
		// Non-ASCII bytes are stripped by Go's cookie
		// writer and ride as obs-text in a header:
		// either way the sent credential is not the
		// configured one (review 2026-12-23).
		if r > 0x7e {
			return true
		}
	}
	if !headers && strings.ContainsAny(vs, "\"\\") {
		// '"' and '\' are stripped by Go's cookie
		// writer, so the sent value differs from the
		// configured one.
		return true
	}
	if headers || !strings.Contains(vs, ";") {
		return false
	}
	parts := strings.Split(vs, ";")
	for _, tail := range parts[1:] {
		attr := strings.ToLower(strings.TrimSpace(tail))
		name, _, _ := strings.Cut(attr, "=")
		switch strings.TrimSpace(name) {
		case "path", "domain", "expires", "max-age",
			"samesite", "secure", "httponly", "partitioned":
		default:
			return true
		}
	}
	return false
}

// Bounds for nodeToAny (fuzz wave 2026-12-16): a real
// identities file is a handful of levels deep and a few
// hundred nodes at most. The caps turn hostile shapes —
// a self-referential alias (infinite recursion, stack
// overflow), deeply nested flow collections, and anchor
// expansion blow-ups (each alias re-expands its target)
// — into a plain config error instead of a crash or a
// memory blow-up.
const (
	maxYAMLDepth = 128
	maxYAMLNodes = 100000
)

// nodeToAny converts a yaml.Node tree into plain Go values shaped
// like PyYAML's safe_load output: mappings as map[any]any, sequences
// as []any, scalars as string/int/bool/float64/nil.
func nodeToAny(n *yaml.Node) (any, error) {
	w := &nodeWalker{budget: maxYAMLNodes, active: map[*yaml.Node]bool{}}
	return w.walk(n, 0)
}

type nodeWalker struct {
	budget int
	// active holds container nodes on the current
	// expansion path; re-entering one means an alias
	// cycle. Sibling reuse of an anchor is fine — the
	// node leaves active when its expansion returns.
	active map[*yaml.Node]bool
}

func (w *nodeWalker) walk(n *yaml.Node, depth int) (any, error) {
	if n == nil {
		return nil, fmt.Errorf("unsupported YAML alias with no target")
	}
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("YAML nesting deeper than %d levels", maxYAMLDepth)
	}
	w.budget--
	if w.budget < 0 {
		return nil, fmt.Errorf("YAML expands beyond %d nodes (anchor expansion?)", maxYAMLNodes)
	}
	switch n.Kind {
	case 0:
		return nil, nil
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return w.walk(n.Content[0], depth+1)
	case yaml.MappingNode, yaml.SequenceNode:
		if w.active[n] {
			return nil, fmt.Errorf("YAML alias cycle: a node contains itself")
		}
		w.active[n] = true
		defer delete(w.active, n)
		if n.Kind == yaml.SequenceNode {
			s := make([]any, 0, len(n.Content))
			for _, c := range n.Content {
				v, err := w.walk(c, depth+1)
				if err != nil {
					return nil, err
				}
				s = append(s, v)
			}
			return s, nil
		}
		m := make(map[any]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, err := w.walk(n.Content[i], depth+1)
			if err != nil {
				return nil, err
			}
			// A complex key (sequence/mapping, or a
			// !!binary scalar decoding to []byte) is
			// unhashable: using it as a map key panics.
			// Reject it as malformed config instead.
			if !hashableYAMLKey(k) {
				return nil, fmt.Errorf("unsupported YAML mapping key of type %T", k)
			}
			v, err := w.walk(n.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			if _, dup := m[k]; dup {
				// The key is not echoed: a credential
				// pasted into key position must not land
				// in error output or logs.
				return nil, fmt.Errorf(
					"duplicate YAML key; refusing to silently keep only the last value")
			}
			m[k] = v
		}
		return m, nil
	case yaml.AliasNode:
		return w.walk(n.Alias, depth+1)
	case yaml.ScalarNode:
		var v any
		if err := n.Decode(&v); err != nil {
			return nil, err
		}
		return v, nil
	}
	return nil, fmt.Errorf("unsupported YAML node kind %d", n.Kind)
}

// hashableYAMLKey reports whether a decoded YAML value
// can be a Go map key: the scalar shapes yaml.v3
// produces, minus []byte (!!binary).
func hashableYAMLKey(k any) bool {
	switch k.(type) {
	case nil, string, bool, int, int64, uint64, float64, time.Time:
		return true
	}
	return false
}

// checkTypoFields refuses near-miss spellings of the
// known entry fields: a typo'd 'rolee' would silently
// disable the role enforcement the operator asked for,
// while genuinely unknown fields (team:, notes:) stay
// ignored as before.
func checkTypoFields(m map[any]any, where string) error {
	known := []string{"label", "role", "auth_headers", "cookies"}
	// Name/value credential parked on the entry
	// (lane L wave 17).
	for _, nameKey := range []string{"name", "key", "field"} {
		if name, ok := m[nameKey].(string); ok &&
			unreadAuthField(normaliseFieldName(name)) {
			return configError(
				"%s contains a name/value credential carrier, which the loader does not read; refusing to silently ignore credential material — use 'auth_headers' or 'cookies'.",
				where)
		}
	}
	for key := range m {
		ks, ok := key.(string)
		if !ok {
			continue
		}
		if ks == "<<" {
			// A YAML merge key is not expanded by the
			// loader: material merged in from an anchor
			// would be silently ignored while the
			// identity rides on its remaining fields
			// (review 2026-12-23).
			return configError(
				"%s contains a YAML merge key '<<', which the loader does not expand; refusing to silently ignore merged fields — spell the fields out.",
				where)
		}
		normalised := normaliseFieldName(ks)
		for _, k := range known {
			if ks == k {
				goto next
			}
			if normalised == normaliseFieldName(k) {
				// A case/separator variant ('Role:',
				// 'authHeaders:') is not read by the
				// loader, so treating it as known would
				// silently drop the declaration — for
				// role that fails open. Refuse it and
				// name the exact field instead.
				return configError(
					"%s contains field %q; field names are case-sensitive — use '%s'.",
					where, safeFieldEcho(ks), k)
			}
		}
		if unreadAuthField(normalised) {
			// Auth material parked in a plausible but
			// unread field (Lane AI): the identity
			// would ride on its remaining material
			// while the operator believes this field
			// is in force. Genuinely unknown fields
			// (team:, notes:) stay ignored; these
			// names only ever mean credentials. The
			// value is never echoed.
			return configError(
				"%s contains field %q, which the loader does not read; refusing to silently ignore credential material — use 'auth_headers' or 'cookies'.",
				where, safeFieldEcho(ks))
		}
		for _, k := range known {
			nk := normaliseFieldName(k)
			if editDistance(normalised, nk) <= 1 ||
				strings.TrimSuffix(normalised, "s") == nk ||
				normalised == nk+"s" {
				// %q, not '%s': a field name carrying
				// terminal escapes must come back
				// escaped, never raw.
				return configError(
					"%s contains field %q, which looks like a misspelling of '%s'; refusing to silently ignore it.",
					where, safeFieldEcho(ks), k)
			}
		}
	next:
	}
	return nil
}

// normaliseFieldName folds a field name for typo and
// unread-field matching: case, and the separator
// spellings operators mix up (auth_headers /
// authHeaders / auth-headers / auth headers).
func normaliseFieldName(name string) string {
	// Percent-encoded spelling (lane L wave 30).
	for i := 0; i < 3; i++ {
		decoded, err := url.QueryUnescape(name)
		if err != nil || decoded == name {
			break
		}
		name = decoded
	}
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if r == '-' || r == '_' || r == ' ' || r == '[' || r == ']' || r == '.' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// unreadAuthField reports whether a normalised field
// name plainly means credential material the loader
// does not read, in singular, plural, separator or
// compound spelling (review 2026-12-23: 'tokens:',
// 'api-key:' and 'session_cookie:' slipped past the
// exact-name list).
func unreadAuthField(normalised string) bool {
	if unreadAuthFields[normalised] ||
		unreadAuthFields[strings.TrimSuffix(normalised, "s")] {
		return true
	}
	for _, word := range []string{
		"token", "password", "passwd", "secret",
		"credential", "authorization", "apikey",
		"sessionid", "sessioncookie", "cookieheader",
		"privatekey",
	} {
		if strings.Contains(normalised, word) {
			return true
		}
	}
	return false
}

// unreadAuthFields are normalised entry field names
// that plainly mean credential material but are not
// fields the loader reads.
var unreadAuthFields = map[string]bool{
	"header": true, "headers": true, "auth": true,
	"credentials": true, "credential": true,
	"token": true, "bearer": true, "session": true,
	"password": true, "passwd": true, "apikey": true,
	"authorization": true, "cookie": true,
	"authtoken": true, "accesstoken": true,
	"secret": true, "jwt": true, "basicauth": true,
	"proxyauthorization": true, "login": true,
	"authheader": true, "cookieheader": true,
	"sessioncookie": true, "bearertoken": true,
	"xapikey": true,
	// Compound carrier spellings (lane L 2026-12-31).
	"authcookie": true, "cookievalue": true,
	"sessionvalue": true, "logincookie": true,
	"authvalue": true, "bearervalue": true,
	"sessionheader": true,
}

func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			cur[j] = min3(cur[j-1]+1, prev[j]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

func min3(a, b, c int) int {
	if a < b {
		if a < c {
			return a
		}
		return c
	}
	if b < c {
		return b
	}
	return c
}

// validCredentialName: header names are RFC 9110 tokens;
// cookie names exclude separators and controls.
func validCredentialName(name string, header bool) bool {
	for _, r := range name {
		if r <= ' ' || r >= 0x7f {
			return false
		}
		if header {
			if strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) {
				return false
			}
		} else if strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) {
			return false
		}
	}
	return name != ""
}
