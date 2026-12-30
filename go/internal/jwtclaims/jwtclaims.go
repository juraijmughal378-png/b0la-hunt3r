// Package jwtclaims is the passive JWT claim inventory (the
// in-lane piece of the 2026-12-03 extra-research candidate #8)
// (Go port).
//
// Active JWT forgery (alg=none, confusion, weak-secret cracking)
// is rejected — it is credential attack territory and DESIGN.md
// lists it as a non-goal. What stays in-lane is passive: decode
// each identity's own token — the token login already issued to
// that identity — and record which claims carry authorisation
// weight (role, scope, permissions, tenant, admin flags) and which
// identify the subject. Those claims are exactly the fields a
// mass-assignment or claim-trust bug would abuse, and comparing
// them across identities shows which claims actually vary between
// two accounts (a claim identical for alice and bob cannot be what
// distinguishes them).
//
// This module is pure and offline: no network I/O, no signature
// verification (the token is our own, already trusted from login),
// and no token value is ever stored or printed — inventories
// record claim names and JSON types only.
//
// Mirrors b0la_hunt3r/jwtclaims.py.
package jwtclaims

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// AuthzClaimNames are the claims that carry authorisation weight:
// the fields a claim-trust bug would abuse. Compared across
// identities by CompareInventories.
var AuthzClaimNames = map[string]bool{
	"role": true, "roles": true, "scope": true, "scopes": true,
	"scp": true, "permissions": true, "perms": true, "groups": true,
	"tenant": true, "tenant_id": true, "tenantId": true,
	"is_admin": true, "admin": true, "isAdmin": true,
	"authorities": true, "access_level": true, "org_id": true,
	"account_type": true, "user_role": true, "userRole": true,
	// 2026-12-19: Django flags, entitlement/clearance
	// vocabulary, organisation/workspace tenancy.
	"is_superuser": true, "superuser": true, "is_staff": true,
	"privileges": true, "entitlements": true, "clearance": true,
	"organization_id": true, "workspace_id": true, "company_id": true,
	// 2026-12-23: singular permission/privilege,
	// group-membership and super-admin spellings.
	"permission": true, "privilege": true, "member_of": true,
	"super_admin": true, "is_super_admin": true,
	"authorization": true,
	// 2026-12-26: role-by-id, singular group,
	// capability lists, ownership and user-type
	// spellings carry the same authorisation weight.
	"role_id": true, "group": true, "capabilities": true,
	"is_owner": true, "owner": true, "user_type": true,
	// 2026-12-28: entitlement vocabulary.
	"tier": true, "plan": true, "level": true, "rank": true,
	// 2026-12-28b: membership/entitlement/access.
	"membership": true, "entitlement": true, "access": true,
	// 2026-12-29: plural membership, Laravel abilities,
	// team tenancy and moderator/staff flags.
	"memberships": true, "abilities": true, "team_id": true,
	"is_moderator": true, "staff": true,
}

// IDClaimNames are the claims that identify the subject of the
// token. "id" counts: inside a token payload a leaf claim named
// `id` is the subject's identifier (Juice Shop embeds its user id
// as `data.id`).
var IDClaimNames = map[string]bool{
	"sub": true, "user_id": true, "userId": true, "uid": true,
	"id": true, "email": true, "username": true,
	"subject": true, "account_id": true,
	"preferred_username": true, "oid": true,
	// 2026-12-19: customer/member/employee IDs, Azure
	// upn/unique_name.
	"customer_id": true, "member_id": true, "employee_id": true,
	"upn": true, "unique_name": true,
	// 2026-12-28: camelCase twins of the snake_case ids.
	"accountId": true, "customerId": true,
	"memberId": true, "employeeId": true,
	// 2026-12-28b: person/contact ids.
	"person_id": true, "personId": true,
	"contact_id": true, "contactId": true,
	// 2026-12-29: login/handle subject spellings.
	"login": true, "handle": true,
}

var sigRe = regexp.MustCompile(`^[A-Za-z0-9_+\-/]+={0,2}$`)

// maxSegment caps a JWT segment we will decode; a real
// header/payload is far smaller (wave 43).
const maxSegment = 256 << 10

// b64URLDecode decodes one base64url JWT segment to a JSON object,
// or reports false when it is not one.
func b64URLDecode(segment string) (map[string]any, bool) {
	if len(segment) > maxSegment {
		return nil, false
	}
	// Excess padding is not a base64 segment spelling
	// any issuer emits; accepting "====" made the
	// header/payload gate looser than the signature
	// gate (2026-12-23).
	if len(segment)-len(strings.TrimRight(segment, "=")) > 2 {
		return nil, false
	}
	segment = strings.TrimRight(segment, "=")
	// Some issuers emit the standard base64 alphabet
	// instead of base64url; this token came from the
	// identity's own auth slot, so translate +/ and
	// let the JSON-object gate decide (2026-12-23).
	segment = strings.NewReplacer("+", "-", "/", "_").Replace(segment)
	padded := segment + strings.Repeat("=", (4-len(segment)%4)%4)
	raw, err := base64.URLEncoding.DecodeString(padded)
	if err != nil {
		return nil, false
	}
	// Duplicate keys are a parser differential (first-
	// wins vs last-wins libraries disagree on alg and
	// claim types), so a segment carrying them at any
	// depth is refused (2026-12-19).
	if !noDuplicateKeys(raw) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value map[string]any
	if err := dec.Decode(&value); err != nil {
		return nil, false
	}
	// Exactly one JSON object: trailing garbage or a
	// second object is not a JWT segment (wave 43).
	if len(bytes.TrimSpace(raw[dec.InputOffset():])) != 0 {
		return nil, false
	}
	if value == nil {
		return nil, false
	}
	return value, true
}

// noDuplicateKeys walks one JSON value and reports
// whether every object in it has distinct keys. A
// malformed value reports false; the caller's decode
// then fails on its own terms.
func noDuplicateKeys(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // 1e999 must not kill the walk
	return walkJSONValue(dec)
}

func walkJSONValue(dec *json.Decoder) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return true
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false
			}
			key, ok := keyTok.(string)
			if !ok || seen[key] {
				return false
			}
			seen[key] = true
			if !walkJSONValue(dec) {
				return false
			}
		}
	case '[':
		for dec.More() {
			if !walkJSONValue(dec) {
				return false
			}
		}
	default:
		return false
	}
	_, err = dec.Token() // closing delimiter
	return err == nil
}

// DecodeJWT splits a JWT into (header, payload) without verifying
// the signature — passive inspection of our own token only.
//
// It reports false for anything that is not a three-segment JWT
// with JSON header and payload.
func DecodeJWT(token string) (map[string]any, map[string]any, bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, nil, false
	}
	header, ok := b64URLDecode(parts[0])
	if !ok {
		return nil, nil, false
	}
	payload, ok := b64URLDecode(parts[1])
	if !ok {
		return nil, nil, false
	}
	if parts[2] != "" && !sigRe.MatchString(parts[2]) {
		return nil, nil, false
	}
	return header, payload, true
}

// jsonType names the JSON type of a decoded value.
func jsonType(value any) string {
	switch value.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64, json.Number:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}

// TokenForIdentity returns the identity's own bearer token, from
// its auth headers or its `token` cookie — whichever it carries —
// or "" when it carries neither.
func tokenCandidates(identity models.Identity) []string {
	out := []string{}
	out = append(out, tokenFromHeaders(identity)...)
	for _, name := range []string{
		"token", "access_token", "accessToken", "jwt", "auth_token",
		// 2026-12-19: OIDC id_token and session cookies
		// carrying a JWT. Unparseable values are skipped
		// by the caller, so extra names cannot shadow a
		// real token.
		"id_token", "idToken", "session", "sessionid",
	} {
		// Case-variant duplicate names resolve in a
		// fixed order (exact-case first), never by map
		// iteration (wave 43).
		for _, cookieName := range sortedNameVariants(identity.Cookies, name) {
			value := identity.Cookies[cookieName]
			value = strings.Trim(strings.TrimSpace(value), `"'`)
			if fields := strings.Fields(value); len(fields) == 2 &&
				tokenScheme(fields[0]) {
				value = fields[1]
			}
			if value != "" {
				out = append(out, value)
				// Percent-encoded dots (some frameworks
				// encode cookie values) decode to the
				// same token (2026-12-19).
				if strings.Contains(value, "%2") {
					if unescaped, err := url.PathUnescape(value); err == nil &&
						unescaped != value {
						out = append(out, unescaped)
					}
				}
			}
		}
	}
	return out
}

// tokenFromHeaders collects header-carried candidates:
// Authorization Bearer (capitalised spelling first,
// wave 43), a raw JWT in Authorization with no scheme,
// and the X-*-Token header family (2026-12-19).
func tokenFromHeaders(identity models.Identity) []string {
	out := []string{}
	for _, name := range sortedNameVariants(identity.AuthHeaders, "authorization") {
		// Quoted spelling, as cookie/X-*-Token values
		// already allow (2026-12-23). Duplicate
		// Authorization headers merged by a proxy
		// arrive comma-joined, and a doubled scheme
		// word (Bearer Bearer <jwt>) names the same
		// carrier (2026-12-29b).
		value := strings.Trim(strings.TrimSpace(identity.AuthHeaders[name]), `"'`)
		for _, part := range strings.Split(value, ",") {
			fields := strings.Fields(strings.TrimSpace(part))
			for len(fields) > 2 && tokenScheme(fields[0]) &&
				tokenScheme(fields[1]) {
				fields = fields[1:]
			}
			if len(fields) == 2 && tokenScheme(fields[0]) {
				out = append(out, fields[1])
			} else if jwtShaped(strings.TrimSpace(part)) {
				out = append(out, strings.TrimSpace(part))
			}
		}
	}
	for _, header := range []string{
		"x-access-token", "x-auth-token", "x-jwt", "x-id-token",
	} {
		for _, name := range sortedNameVariants(identity.AuthHeaders, header) {
			value := strings.Trim(strings.TrimSpace(identity.AuthHeaders[name]), `"'`)
			if fields := strings.Fields(value); len(fields) == 2 &&
				tokenScheme(fields[0]) {
				value = fields[1]
			}
			if value != "" {
				out = append(out, value)
			}
		}
	}
	return out
}

// tokenScheme reports whether an Authorization scheme
// word names a JWT carrier: Bearer, plus the Token and
// JWT schemes some stacks use for the same token
// (2026-12-29). Basic is not a JWT carrier.
func tokenScheme(scheme string) bool {
	switch strings.ToLower(scheme) {
	case "bearer", "token", "jwt":
		return true
	}
	return false
}

// jwtShaped reports whether a value has the three
// dot-separated segments of a JWT (shape only; decode
// decides).
func jwtShaped(value string) bool {
	return strings.Count(value, ".") == 2 &&
		!strings.ContainsAny(value, " \t\r\n")
}

func sortedNameVariants(m map[string]string, name string) []string {
	var out []string
	for key := range m {
		// Homoglyph/fullwidth header and cookie names
		// fold like the plain spelling (2026-12-26).
		if strings.EqualFold(strings.TrimSpace(foldLookalikes(key)), name) {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

func TokenForIdentity(identity models.Identity) string {
	// First parseable candidate: a junk Authorization
	// header must not shadow a real cookie token
	// (2026-12-19).
	for _, candidate := range tokenCandidates(identity) {
		if _, _, ok := DecodeJWT(candidate); ok {
			return candidate
		}
	}
	return ""
}

// claimEntries returns claim (dotted-name, JSON type) pairs for a
// payload.
//
// Object-valued claims are expanded one dotted level at a time
// (data -> data.role, data.email …) so authorisation weight hiding
// inside a nested object — Juice Shop puts its role inside a data
// object — is still inventoried. Depth is capped so a pathological
// token cannot recurse forever; names only, values are never kept.
func claimEntries(payload map[string]any, prefix string, depth int) []models.CoreProjectionPair {
	entries := []models.CoreProjectionPair{}
	for name, value := range payload {
		dotted := prefix + sanitiseClaimName(name)
		entries = append(entries, models.CoreProjectionPair{Path: dotted, Value: jsonType(value)})
		if depth < 8 {
			switch nested := value.(type) {
			case map[string]any:
				entries = append(entries, claimEntries(nested, dotted+".", depth+1)...)
			case []any:
				entries = append(entries, arrayClaimEntries(nested, dotted+".", depth+1)...)
			}
		}
	}
	return entries
}

// leafName returns the last dotted segment of a claim name.
func leafName(dotted string) string {
	if i := strings.LastIndex(dotted, "."); i >= 0 {
		return dotted[i+1:]
	}
	return dotted
}

// InventoryForIdentity returns the passive claim inventory for
// one identity, or nil when the identity carries no parseable JWT.
func InventoryForIdentity(identity models.Identity) *models.JwtClaimInventory {
	var header, payload map[string]any
	ok := false
	for _, token := range tokenCandidates(identity) {
		if header, payload, ok = DecodeJWT(token); ok {
			break
		}
	}
	if !ok {
		return nil
	}
	entries := claimEntries(payload, "", 0)
	seenEntry := map[string]bool{}
	deduped := entries[:0]
	for _, e := range entries {
		key := e.Path + "\x00" + e.Value.(string)
		if !seenEntry[key] {
			seenEntry[key] = true
			deduped = append(deduped, e)
		}
	}
	entries = deduped
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Value.(string) < entries[j].Value.(string)
	})
	authz := []string{}
	ids := []string{}
	for _, entry := range entries {
		leaf := normaliseClaimLeaf(leafName(entry.Path))
		if authzNormalised[leaf] && !containsStr(authz, entry.Path) {
			authz = append(authz, entry.Path)
		}
		if idNormalised[leaf] && !containsStr(ids, entry.Path) {
			ids = append(ids, entry.Path)
		}
	}
	sort.Strings(authz)
	sort.Strings(ids)
	algorithm := algorithmFromHeader(header)
	// Every exp spelling counts (2026-12-25): case and
	// homoglyph variants ("EXP", "еxp") are read as
	// expiry by some verifiers, so
	// HasExpiry is true only when an exp spelling exists
	// and every spelling is a positive NumericDate. A
	// dead or unparseable spelling keeps the identity on
	// the NoExpiry list rather than hiding it.
	hasExpiry := false
	seenExpiry := false
	for key, exp := range payload {
		if !strings.EqualFold(foldLookalikes(key), "exp") {
			continue
		}
		seenExpiry = true
		positive := false
		// NumericDate only, as pinned: a quoted exp is
		// not an expiry, and an overflowing number
		// (1e999 -> +Inf) still names one.
		if n, ok := exp.(json.Number); ok {
			if f, _ := n.Float64(); f > 0 {
				positive = true
			}
		}
		if !positive {
			seenExpiry = false
			break
		}
	}
	hasExpiry = seenExpiry
	return &models.JwtClaimInventory{
		IdentityLabel: normalizeLabel(identity.Label),
		Claims:        entries,
		AuthzClaims:   authz,
		IDClaims:      ids,
		Algorithm:     algorithm,
		HasExpiry:     hasExpiry,
	}
}

// pythonStr renders a header value the way Python's str() does.
func pythonStr(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case bool:
		if v {
			return "True"
		}
		return "False"
	case nil:
		return "None"
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(raw)
	}
}

// InventoryComparison is the cross-identity claim comparison
// returned by CompareInventories.
type InventoryComparison struct {
	// DifferingClaims are claim names present in some identities
	// but not all, or with a different JSON type somewhere — the
	// claims that actually vary between accounts, hence the fields
	// a claim-trust bug could abuse to tell accounts apart.
	DifferingClaims []string
	// SharedAuthzClaims are authorisation-weight claims present in
	// every identity.
	SharedAuthzClaims []string
	// NoExpiry lists the identities whose token carries no `exp`.
	NoExpiry []string
}

// CompareInventories compares claim inventories across identities.
func CompareInventories(inventories []models.JwtClaimInventory) InventoryComparison {
	empty := InventoryComparison{
		DifferingClaims:   []string{},
		SharedAuthzClaims: []string{},
		NoExpiry:          []string{},
	}
	if len(inventories) == 0 {
		return empty
	}
	// Claim paths are sanitised on the way in: a
	// hand-built inventory must not smuggle secret-
	// shaped or newline-bearing paths into the
	// comparison (2026-12-19). A path recorded with
	// two types in one inventory keeps both: the type
	// set is the state, never last-wins.
	byLabel := make([]map[string]string, 0, len(inventories))
	allNames := make(map[string]bool)
	for _, inv := range inventories {
		types := make(map[string]map[string]bool, len(inv.Claims))
		for _, entry := range inv.Claims {
			typ, _ := entry.Value.(string)
			path := sanitiseClaimPath(entry.Path)
			if types[path] == nil {
				types[path] = map[string]bool{}
			}
			types[path][typ] = true
			allNames[path] = true
		}
		claims := make(map[string]string, len(types))
		for path, set := range types {
			joined := make([]string, 0, len(set))
			for typ := range set {
				joined = append(joined, typ)
			}
			sort.Strings(joined)
			claims[path] = strings.Join(joined, "+")
		}
		byLabel = append(byLabel, claims)
	}
	names := make([]string, 0, len(allNames))
	for name := range allNames {
		names = append(names, name)
	}
	sort.Strings(names)
	differing := []string{}
	for _, name := range names {
		seen := make(map[string]bool)
		for _, claims := range byLabel {
			if typ, ok := claims[name]; ok {
				seen[typ] = true
			} else {
				seen["\x00missing"] = true
			}
		}
		if len(seen) > 1 {
			differing = append(differing, name)
		}
	}
	shared := map[string]bool{}
	for i, inv := range inventories {
		set := make(map[string]bool, len(inv.AuthzClaims))
		for _, name := range inv.AuthzClaims {
			set[sanitiseClaimPath(name)] = true
		}
		if i == 0 {
			shared = set
		} else {
			for name := range shared {
				if !set[name] {
					delete(shared, name)
				}
			}
		}
	}
	sharedAuthz := make([]string, 0, len(shared))
	for name := range shared {
		sharedAuthz = append(sharedAuthz, name)
	}
	sort.Strings(sharedAuthz)
	noExpiry := []string{}
	for _, inv := range inventories {
		label := normalizeLabel(inv.IdentityLabel)
		if label != "" && !inv.HasExpiry && !containsStr(noExpiry, label) {
			noExpiry = append(noExpiry, label)
		}
	}
	sort.Strings(noExpiry)
	return InventoryComparison{
		DifferingClaims:   differing,
		SharedAuthzClaims: sharedAuthz,
		NoExpiry:          noExpiry,
	}
}

func normaliseClaimLeaf(leaf string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(foldLookalikes(leaf)))
}

var authzNormalised = func() map[string]bool {
	out := map[string]bool{}
	for name := range AuthzClaimNames {
		out[normaliseClaimLeaf(name)] = true
	}
	return out
}()

var idNormalised = func() map[string]bool {
	out := map[string]bool{}
	for name := range IDClaimNames {
		out[normaliseClaimLeaf(name)] = true
	}
	return out
}()

func containsStr(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

var claimNameRe = regexp.MustCompile(`^[A-Za-z0-9_\-\.]{1,64}$`)

// sanitiseClaimName: claim names are recorded, so a
// secret-shaped or email-shaped name must not leak.
// Namespaced names (Auth0 URI namespaces, Microsoft
// schema URIs, URNs) keep only their leaf under a
// {ns} marker: the namespace can carry secret
// material, the leaf carries the authorisation weight
// (2026-12-19). Lookalike spellings (fullwidth,
// homoglyph, format characters) fold to the plain
// name instead of vanishing (2026-12-19).
func sanitiseClaimName(name string) string {
	name = strings.Trim(foldLookalikes(name), ".")
	if i := strings.LastIndexAny(name, "/:"); i >= 0 {
		leaf := sanitiseClaimName(name[i+1:])
		if leaf == "{claim}" {
			return "{claim}"
		}
		return "{ns}." + leaf
	}
	lower := strings.ToLower(name)
	if !claimNameRe.MatchString(name) || strings.Contains(name, "@") ||
		len(name) > 32 || strings.Contains(lower, "secret") ||
		strings.Contains(lower, "password") || strings.Contains(lower, "s3cr3t") ||
		credentialPrefix(lower) || tokenShapedName(name) ||
		idShapedClaimName(name) {
		return "{claim}"
	}
	return name
}

// credentialPrefixes are provider credential shapes a
// claim name or identity label must never print
// verbatim (2026-12-19).
var credentialPrefixes = []string{
	"sk-", "sk_live", "sk_test", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
	"xoxa-", "xoxp-", "xoxr-", "xoxs-", "akia", "asia",
	"aiza", "ya29.",
}

// distinctiveCredentialPrefixes match anywhere in the
// string, even glued after other text ("alice:sk_live_…",
// "xsk_live_…"): no ordinary word contains them, so the
// separator boundary below only guards the ambiguous
// short prefixes ("sk-" inside "task-force", "akia"
// inside a longer word) (2026-12-30).
var distinctiveCredentialPrefixes = []string{
	"sk_live", "sk_test", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "glpat-", "xoxb-",
	"xoxa-", "xoxp-", "xoxr-", "xoxs-", "ya29.",
}

func credentialPrefix(lower string) bool {
	for _, prefix := range distinctiveCredentialPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, prefix := range credentialPrefixes {
		// A credential prefix buried after a short stem
		// (x-sk_live_...) is still credential material;
		// a prefix glued inside an ordinary word
		// (task-force) is not (2026-12-26).
		for start := 0; ; {
			i := strings.Index(lower[start:], prefix)
			if i < 0 {
				break
			}
			i += start
			if i == 0 || strings.ContainsRune("-_.", rune(lower[i-1])) {
				return true
			}
			start = i + 1
		}
	}
	return false
}

// tokenShapedName reports whether a name is a long
// token wearing a name's clothes (20+ chars). Mixed
// upper+lower+digit always counts; a single-case
// letter+digit run with no separator counts too — a
// 24-char lowercase alphanumeric secret recorded
// verbatim was the same leak in one case
// (2026-12-23). Ordinary claim vocabulary either
// carries a separator (preferred_username) or no
// digit (organizationIdentifier).
func tokenShapedName(name string) bool {
	if len(name) < 20 {
		return false
	}
	var upper, lower, digit, separator bool
	for _, r := range name {
		switch {
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= '0' && r <= '9':
			digit = true
		case r == '_' || r == '-' || r == '.':
			separator = true
		}
	}
	if upper && lower && digit {
		return true
	}
	return digit && (upper || lower) && !separator
}

// algorithmFromHeader reads the header alg, judging
// case-variant spellings ({"Alg":"none"}) worst-first
// like duplicate keys: a "none" in any spelling is the
// recorded algorithm, since case-insensitive JSON
// binders exist on verifier stacks (2026-12-23).
func algorithmFromHeader(header map[string]any) string {
	keys := make([]string, 0, len(header))
	for key := range header {
		// Homoglyph/fullwidth spellings ("аlg") fold to
		// the plain name (2026-12-25): a "none" hiding
		// behind a Cyrillic а is still recorded worst-first.
		if strings.EqualFold(foldLookalikes(key), "alg") {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	algorithm := ""
	for _, key := range keys {
		if normaliseAlg(header[key]) == "none" {
			return "none"
		}
		if key == "alg" || algorithm == "" {
			algorithm = normaliseAlg(header[key])
		}
	}
	return algorithm
}

// foldLookalikes folds fullwidth ASCII and Cyrillic/
// Greek homoglyph letters to the Latin letter they
// imitate and drops format/bidi characters, so a
// lookalike claim name aggregates with the plain
// spelling (2026-12-19, sibling pattern in exposure
// and shadow).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		case r >= 0x200b && r <= 0x200f || r == 0xfeff ||
			r == 0x00ad || r == 0x2060 ||
			r >= 0x202a && r <= 0x202e ||
			r >= 0x2066 && r <= 0x2069:
			return -1
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		return r
	}, s)
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'κ': 'k', 'ι': 'i', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'τ': 't', 'χ': 'x', 'ω': 'w',
}

// sanitiseClaimPath sanitises a dotted claim path from
// a hand-built inventory segment by segment, so
// comparison output cannot smuggle secret-shaped or
// newline-bearing paths (2026-12-19). {ns}/{claim}
// markers recorded by sanitiseClaimName pass through.
func sanitiseClaimPath(path string) string {
	if strings.ContainsAny(path, "/:") {
		return sanitiseClaimName(path)
	}
	segments := strings.Split(path, ".")
	for i, segment := range segments {
		if segment == "{ns}" || segment == "{claim}" {
			continue
		}
		segments[i] = sanitiseClaimName(segment)
	}
	return strings.Join(segments, ".")
}

// idShapedClaimName reports whether a claim name is an
// identifier value wearing a name's clothes: a long
// all-hex string (ObjectId, dashless UUID) is recorded
// folded, never verbatim (wave 43).
func idShapedClaimName(name string) bool {
	if len(name) < 16 {
		return false
	}
	for _, r := range name {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' ||
			r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

func normaliseAlg(value any) string {
	// An array alg (["HS256","none"]) is judged
	// worst-first over its elements, as duplicate
	// keys are (2026-12-29c).
	if items, ok := value.([]any); ok {
		algorithm := "other"
		for _, item := range items {
			if normaliseAlg(item) == "none" {
				return "none"
			}
			if algorithm == "other" {
				algorithm = normaliseAlg(item)
			}
		}
		return algorithm
	}
	alg, ok := value.(string)
	if !ok {
		return "other"
	}
	// Disguised spellings (homoglyph, fullwidth,
	// zero-width, NUL-truncated) judge like the plain
	// alg, as in jwtalg (2026-12-26).
	trimmed := strings.TrimSpace(foldLookalikes(alg))
	if i := strings.IndexByte(trimmed, 0); i >= 0 {
		trimmed = strings.TrimSpace(trimmed[:i])
	}
	if strings.EqualFold(trimmed, "none") {
		return "none"
	}
	switch strings.ToUpper(trimmed) {
	case "HS256", "HS384", "HS512", "RS256", "RS384", "RS512",
		"ES256", "ES384", "ES512", "PS256", "PS384", "PS512",
		"EDDSA", "ES256K":
		return strings.ToUpper(trimmed)
	}
	return "other"
}

// normalizeLabel folds an identity label to its first
// field with controls blanked and zero-width characters
// dropped, so padding spellings aggregate and a label
// cannot inject report lines (wave 43, sibling pattern).
func normalizeLabel(label string) string {
	// Encoded spellings (alice%40…, sk%5Flive_…) decode
	// before judging, as headerpolicy labels already do,
	// so the encoded form cannot print what the plain
	// form redacts (2026-12-30b).
	for i := 0; i < 3; i++ {
		decoded := label
		if unescaped, err := url.PathUnescape(decoded); err == nil {
			decoded = unescaped
		}
		decoded = html.UnescapeString(decoded)
		if decoded == label {
			break
		}
		label = decoded
	}
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	// A token- or email-shaped label is credential/PII
	// material, not an identity name (2026-12-19).
	lower := strings.ToLower(fields[0])
	if strings.Contains(fields[0], "@") ||
		credentialPrefix(lower) ||
		// A password/secret-bearing label
		// ("bob:password-…", "bob:secret-…") carries
		// the value after the word, as a claim name
		// already judges it (2026-12-30/30b), and a
		// credential pair (token=…, api_key:…) carries
		// it after the separator.
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "s3cr3t") ||
		credentialPairLabel(lower) ||
		tokenShapedName(fields[0]) ||
		jwtShaped(fields[0]) {
		return "{redacted}"
	}
	return fields[0]
}

// credentialPairLabel reports a name=value / name:value
// label whose name names a credential (2026-12-30b,
// exposure/headerpolicy parity).
func credentialPairLabel(lower string) bool {
	i := strings.IndexAny(lower, "=:")
	if i <= 0 || i == len(lower)-1 {
		return false
	}
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, lower[:i])
	switch name {
	case "key", "token", "secret", "password", "passwd", "pwd",
		"auth", "session", "sessionid", "sid", "apikey",
		"credential", "credentials", "privatekey", "bearer",
		"cookie", "otp", "pin", "user", "username", "root":
		return true
	}
	for _, suffix := range []string{"token", "secret", "password",
		"passwd", "credential", "credentials", "apikey",
		"privatekey", "sessionid"} {
		if strings.HasSuffix(name, suffix) && len(name) > len(suffix) {
			return true
		}
	}
	if strings.HasSuffix(name, "key") && len(name) > 3 {
		switch name {
		case "monkey", "turkey", "hockey", "donkey", "whiskey":
			return false
		}
		return true
	}
	return false
}

// arrayClaimEntries expands objects inside an array claim
// (including array-in-array nesting, wave 43) under the
// array claim's dotted prefix.
func arrayClaimEntries(items []any, prefix string, depth int) []models.CoreProjectionPair {
	entries := []models.CoreProjectionPair{}
	if depth > 8 {
		return entries
	}
	for _, item := range items {
		switch typed := item.(type) {
		case map[string]any:
			entries = append(entries, claimEntries(typed, prefix, depth)...)
		case []any:
			entries = append(entries, arrayClaimEntries(typed, prefix, depth+1)...)
		}
	}
	return entries
}
