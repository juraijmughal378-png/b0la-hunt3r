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
}

var sigRe = regexp.MustCompile(`^[A-Za-z0-9_-]+={0,2}$`)

// maxSegment caps a JWT segment we will decode; a real
// header/payload is far smaller (wave 43).
const maxSegment = 256 << 10

// b64URLDecode decodes one base64url JWT segment to a JSON object,
// or reports false when it is not one.
func b64URLDecode(segment string) (map[string]any, bool) {
	if len(segment) > maxSegment {
		return nil, false
	}
	padded := segment + strings.Repeat("=", (4-len(segment)%4)%4)
	raw, err := base64.URLEncoding.DecodeString(padded)
	if err != nil {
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
	if t := tokenFromHeaders(identity); t != "" {
		out = append(out, t)
	}
	for _, name := range []string{"token", "access_token", "accessToken", "jwt", "auth_token"} {
		// Case-variant duplicate names resolve in a
		// fixed order (exact-case first), never by map
		// iteration (wave 43).
		for _, cookieName := range sortedNameVariants(identity.Cookies, name) {
			value := identity.Cookies[cookieName]
			value = strings.Trim(strings.TrimSpace(value), `"'`)
			if fields := strings.Fields(value); len(fields) == 2 &&
				strings.EqualFold(fields[0], "bearer") {
				value = fields[1]
			}
			if value != "" {
				out = append(out, value)
			}
		}
	}
	return out
}

func tokenFromHeaders(identity models.Identity) string {
	for _, name := range sortedNameVariants(identity.AuthHeaders, "authorization") {
		fields := strings.Fields(identity.AuthHeaders[name])
		if len(fields) == 2 && strings.EqualFold(fields[0], "bearer") {
			return fields[1]
		}
	}
	return ""
}

// sortedNameVariants returns the map keys that match name
// case-insensitively (after trimming) in byte order
// (capitalised spelling first), so duplicate spellings
// resolve deterministically, never by map iteration
// (wave 43).
func sortedNameVariants(m map[string]string, name string) []string {
	var out []string
	for key := range m {
		if strings.EqualFold(strings.TrimSpace(key), name) {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}

func TokenForIdentity(identity models.Identity) string {
	candidates := tokenCandidates(identity)
	if len(candidates) == 0 {
		return ""
	}
	return candidates[0]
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
	algorithm := ""
	if alg, ok := header["alg"]; ok {
		algorithm = normaliseAlg(alg)
	}
	hasExpiry := false
	if exp, ok := payload["exp"]; ok {
		if n, ok := exp.(json.Number); ok {
			if f, _ := n.Float64(); f > 0 {
				hasExpiry = true
			}
		}
	}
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
	byLabel := make([]map[string]string, 0, len(inventories))
	allNames := make(map[string]bool)
	for _, inv := range inventories {
		claims := make(map[string]string, len(inv.Claims))
		for _, entry := range inv.Claims {
			typ, _ := entry.Value.(string)
			claims[entry.Path] = typ
			allNames[entry.Path] = true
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
			set[name] = true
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
	}, strings.ToLower(leaf))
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
func sanitiseClaimName(name string) string {
	lower := strings.ToLower(name)
	if !claimNameRe.MatchString(name) || strings.Contains(name, "@") ||
		len(name) > 32 || strings.Contains(lower, "secret") ||
		strings.Contains(lower, "password") || strings.Contains(lower, "s3cr3t") ||
		idShapedClaimName(name) {
		return "{claim}"
	}
	return name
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

var algRe = regexp.MustCompile(`^[A-Za-z0-9_\-]{1,32}$`)

func normaliseAlg(value any) string {
	alg, ok := value.(string)
	if !ok {
		return "other"
	}
	trimmed := strings.TrimSpace(alg)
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
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if r >= 0x200b && r <= 0x200d || r == 0xfeff {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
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
