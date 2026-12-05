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
	"encoding/base64"
	"encoding/json"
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
}

// IDClaimNames are the claims that identify the subject of the
// token. "id" counts: inside a token payload a leaf claim named
// `id` is the subject's identifier (Juice Shop embeds its user id
// as `data.id`).
var IDClaimNames = map[string]bool{
	"sub": true, "user_id": true, "userId": true, "uid": true,
	"id": true, "email": true, "username": true,
}

// b64URLDecode decodes one base64url JWT segment to a JSON object,
// or reports false when it is not one.
func b64URLDecode(segment string) (map[string]any, bool) {
	padded := segment + strings.Repeat("=", (4-len(segment)%4)%4)
	raw, err := base64.URLEncoding.DecodeString(padded)
	if err != nil {
		return nil, false
	}
	var value map[string]any
	if err := json.Unmarshal(raw, &value); err != nil {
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
func TokenForIdentity(identity models.Identity) string {
	if header, ok := identity.AuthHeaders["Authorization"]; ok && strings.HasPrefix(header, "Bearer ") {
		return header[len("Bearer "):]
	}
	if token, ok := identity.Cookies["token"]; ok && token != "" {
		return token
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
		dotted := prefix + name
		entries = append(entries, models.CoreProjectionPair{Path: dotted, Value: jsonType(value)})
		if nested, ok := value.(map[string]any); ok && depth < 4 {
			entries = append(entries, claimEntries(nested, dotted+".", depth+1)...)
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
	token := TokenForIdentity(identity)
	if token == "" {
		return nil
	}
	header, payload, ok := DecodeJWT(token)
	if !ok {
		return nil
	}
	entries := claimEntries(payload, "", 0)
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Value.(string) < entries[j].Value.(string)
	})
	authz := []string{}
	ids := []string{}
	for _, entry := range entries {
		leaf := leafName(entry.Path)
		if AuthzClaimNames[leaf] {
			authz = append(authz, entry.Path)
		}
		if IDClaimNames[leaf] {
			ids = append(ids, entry.Path)
		}
	}
	sort.Strings(authz)
	sort.Strings(ids)
	algorithm := ""
	if alg, ok := header["alg"]; ok {
		algorithm = pythonStr(alg)
	}
	_, hasExpiry := payload["exp"]
	return &models.JwtClaimInventory{
		IdentityLabel: identity.Label,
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
	byLabel := make(map[string]map[string]string, len(inventories))
	allNames := make(map[string]bool)
	for _, inv := range inventories {
		claims := make(map[string]string, len(inv.Claims))
		for _, entry := range inv.Claims {
			claims[entry.Path] = entry.Value.(string)
			allNames[entry.Path] = true
		}
		byLabel[inv.IdentityLabel] = claims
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
		if !inv.HasExpiry {
			noExpiry = append(noExpiry, inv.IdentityLabel)
		}
	}
	sort.Strings(noExpiry)
	return InventoryComparison{
		DifferingClaims:   differing,
		SharedAuthzClaims: sharedAuthz,
		NoExpiry:          noExpiry,
	}
}
