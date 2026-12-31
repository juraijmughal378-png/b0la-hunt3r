package oracle

// Shared-by-design declarations (lane A, 2026-12-23;
// adversarial review same day).
//
// The baseline/public controls only downgrade a proof
// when the caller supplied B's baseline traffic or an
// unauthenticated control body. A response can also
// declare the sharing itself: the object carrying the
// canary marker / private value says
// {"shared_with":["bob"]}, {"visibility":"public"} or
// {"collaborators":[{"username":"bob","role":"editor"}]}.
// B receiving — or, on the write path, deleting — such
// an object is legitimate access, not BOLA, however
// cleanly the marker/state proof reproduces. Without
// this check a shared object confirms twice and becomes
// a reportable false positive.
//
// Only explicit declarations count, and only on an
// ancestor object of the proof needle: a public sibling
// in the same list does not downgrade the marker object,
// and "visibility":"shared" / "is_shared":true alone
// does not either (shared with a third party is not
// shared with B; B reading it is still BOLA). The
// declaration must name the accessed-as identity, name
// everyone, or declare the object public.
//
// Review hardening: a declaration that bounds or negates
// the grant is honoured as written. A viewer/read-only
// share legitimises B's read, not B's delete (a viewer
// deleting is privilege escalation, still BOLA); a
// none/revoked/pending/deny entry grants nothing and
// vetoes a plain share of the same name; an explicit
// denied/blocked list vetoes both. Conversely the
// spellings APIs actually emit must not slip past:
// numeric ids, comma lists, GraphQL edges/node wrappers,
// allowed_users, can_view/can_edit, public_read.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// sharingDecl is what one body declares about who may
// access the proof object: public to anyone, shared
// with the named identities (Names, any grant), the
// subset whose grant is not explicitly read-only
// (WriteNames), and identities explicitly denied
// (Denied, a veto). Names are normalised: trimmed,
// lowercased.
type sharingDecl struct {
	// Ambiguous: the body is parser-ambiguous JSON
	// (duplicate object keys, trailing data after the
	// first document, or nesting past the scan cap):
	// first-wins and last-wins readers disagree about
	// what was served, so no declaration in it can be
	// trusted either way and it must never confirm
	// (lane V second pass, 2026-12-29).
	Ambiguous bool
	Public    bool
	// PublicWrite: the public grant is write-capable or
	// capability-unstated. An explicitly read-only public
	// form (public_read, viewers:["everyone"]) sets
	// Public alone — public-read is not public-write
	// (lane AX 2026-12-24).
	PublicWrite bool
	Names       []string
	WriteNames  []string
	Denied      []string
}

func (s sharingDecl) denied(accessed string) bool {
	for _, n := range s.Denied {
		if n == accessed || n == "*" {
			return true
		}
	}
	return false
}

// grants reports whether the declaration makes a READ
// by accessed legitimate, and whether that is because
// the object is public (vs shared with accessed).
func (s sharingDecl) grants(accessed string) (public, shared bool) {
	if s.Ambiguous {
		return true, false
	}
	accessed = foldIdentityLabel(accessed)
	if accessed != "" && s.denied(accessed) {
		return false, false
	}
	if s.Public {
		return true, false
	}
	if accessed == "" {
		return false, false
	}
	for _, n := range s.Names {
		if n == accessed {
			return false, true
		}
	}
	return false, false
}

// grantsWrite is grants for the write/delete path: an
// explicitly read-only share (viewer role, viewers /
// can_view list, permissions bob:read) does not
// legitimise a write. A plain share with no stated
// capability stays ambiguous and still downgrades
// (conservative: never manufacture a finding from a
// legitimately shared object), as does public.
func (s sharingDecl) grantsWrite(accessed string) (public, shared bool) {
	if s.Ambiguous {
		return true, false
	}
	accessed = foldIdentityLabel(accessed)
	if accessed != "" && s.denied(accessed) {
		return false, false
	}
	if s.PublicWrite {
		return true, false
	}
	if accessed == "" {
		return false, false
	}
	for _, n := range s.WriteNames {
		if n == accessed {
			return false, true
		}
	}
	return false, false
}

// finalise dedupes and applies the deny veto to the
// name lists, so snapshot hashes never carry a sharee
// the same body also denies.
func (s *sharingDecl) finalise() {
	s.Denied = dedupeSorted(s.Denied)
	keep := func(in []string) []string {
		var out []string
		for _, n := range dedupeSorted(in) {
			if !s.denied(n) {
				out = append(out, n)
			}
		}
		return out
	}
	s.Names = keep(s.Names)
	s.WriteNames = keep(s.WriteNames)
}

// maxSharingBodyBytes bounds the sharing parse: a body
// larger than this is judged by the other controls
// alone rather than parsed unbounded. It matches the
// replay capture cap (4 MiB, maxDecodeBytes): at the
// old 1 MiB a shared object padded into the 1-4 MiB
// window confirmed because its declaration was never
// parsed (2026-12-25 lane A).
const maxSharingBodyBytes = maxDecodeBytes

// maxSharingNodes bounds the sharing walk. It must
// exceed any node count a maxSharingBodyBytes body can
// carry, or a declaration after a huge sibling array is
// never reached and a shared object confirms (lane AX).
// A 4 MiB body carries at most ~2M minimal nodes.
const maxSharingNodes = 1 << 22

// parseSharingBody parses with UseNumber: numeric
// sharee ids above 2^53 (snowflakes) must not round
// through float64 into a neighbour identity.
// jsonAmbiguousBody reports whether body is JSON whose
// meaning depends on the reader: a duplicate object key
// at any depth (compared after decoding, so an escaped
// spelling is the same key), trailing non-whitespace
// after the first document, or nesting past the scan
// cap. A body that is not JSON at all (HTML, plain
// text) is not ambiguous in this sense — the marker in
// it is judged by the other controls — and neither is
// a malformed first document, which no reader parses
// as the object it gestures at. A UTF-8 BOM is
// stripped first: some servers emit one, and the
// declaration behind it must still be honoured.
func jsonAmbiguousBody(body string) bool {
	trimmed := unwrapJSONPrefix(body)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return false
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dup, ok := scanJSONAmbiguous(dec, 0)
	if !ok {
		return false
	}
	if dup {
		return true
	}
	_, err := dec.Token()
	return err != io.EOF // trailing data after the document
}

// scanJSONAmbiguous token-scans one JSON value,
// reporting (duplicateKeyOrTooDeep, wellFormed).
func scanJSONAmbiguous(dec *json.Decoder, depth int) (bool, bool) {
	if depth > 1000 {
		return true, true
	}
	tok, err := dec.Token()
	if err != nil {
		return false, false
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return false, true
	}
	ambiguous := false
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
				ambiguous = true
			}
			seen[key] = true
			inner, ok := scanJSONAmbiguous(dec, depth+1)
			if !ok {
				return false, false
			}
			ambiguous = ambiguous || inner
		}
	case '[':
		for dec.More() {
			inner, ok := scanJSONAmbiguous(dec, depth+1)
			if !ok {
				return false, false
			}
			ambiguous = ambiguous || inner
		}
	default:
		return false, false
	}
	if _, err := dec.Token(); err != nil {
		return false, false
	}
	return ambiguous, true
}

// stripJSONBOM removes a UTF-8 BOM (and surrounding
// whitespace) so a declaration behind it parses the
// same as one without.
func stripJSONBOM(body string) string {
	return strings.TrimPrefix(strings.TrimSpace(body), "\ufeff")
}

// unwrapJSONPrefix strips the wrappers real APIs put
// around a JSON document — JSONP callback(...), the
// Angular/Google XSSI prefix )]}', and the Facebook
// for(;;); / while(1); guards — returning the document
// itself. Without it a public/shared declaration (or a
// duplicate key) inside such a body was never parsed
// and the marker confirmed (review 2026-12-30). Only
// the sharing/ambiguity reads unwrap; a body that does
// not match a wrapper exactly is returned unchanged.
func unwrapJSONPrefix(body string) string {
	trimmed := stripJSONBOM(body)
	for _, prefix := range []string{
		")]}',", ")]}'", "for(;;);", "for (;;);",
		"while(1);", "while (1);", "while(true);",
	} {
		if rest, ok := strings.CutPrefix(trimmed, prefix); ok {
			rest = strings.TrimSpace(rest)
			if strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "[") {
				return rest
			}
			return trimmed
		}
	}
	// JSONP: identifier(.identifier)* ( JSON ) ;?
	s := strings.TrimPrefix(trimmed, "/**/")
	i := 0
	for i < len(s) {
		c := s[i]
		if isAlnumByte(c) || c == '_' || c == '$' || c == '.' {
			i++
			continue
		}
		break
	}
	j := i
	for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	if i == 0 || j >= len(s) || s[j] != '(' ||
		!(s[0] == '_' || s[0] == '$' ||
			('a' <= s[0] && s[0] <= 'z') || ('A' <= s[0] && s[0] <= 'Z')) ||
		strings.HasSuffix(s[:i], ".") {
		return trimmed
	}
	inner := strings.TrimSpace(s[j+1:])
	inner = strings.TrimSuffix(inner, ";")
	inner = strings.TrimSpace(inner)
	if !strings.HasSuffix(inner, ")") {
		return trimmed
	}
	inner = strings.TrimSpace(inner[:len(inner)-1])
	if strings.HasPrefix(inner, "{") || strings.HasPrefix(inner, "[") {
		return inner
	}
	return trimmed
}

func parseSharingBody(body string) (any, error) {
	dec := json.NewDecoder(strings.NewReader(unwrapJSONPrefix(body)))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	return root, nil
}

// sharingForNeedle returns the sharing declarations on
// every JSON object that is an ancestor of needle (the
// marker or private value) in body. Non-JSON bodies and
// needles absent from the parsed tree declare nothing.
func sharingForNeedle(body, needle string) sharingDecl {
	if needle == "" || len(body) > maxSharingBodyBytes {
		return sharingDecl{}
	}
	if jsonAmbiguousBody(body) {
		return sharingDecl{Ambiguous: true, Public: true, PublicWrite: true}
	}
	root, err := parseSharingBody(body)
	if err != nil {
		return sharingDecl{}
	}
	lowerNeedle := strings.ToLower(needle)
	matcher := newControlMatcher(needle)
	// Budget for decoding base64/hex candidate tokens
	// while hunting an encoded needle (see
	// sharingNeedleIn).
	tokenBudget := 1 << 20
	needleIn := func(t string) bool {
		return sharingNeedleIn(t, needle, lowerNeedle, matcher, &tokenBudget)
	}
	var out sharingDecl
	nodes := 0
	var walk func(v any) bool // reports subtree contains needle
	walk = func(v any) bool {
		nodes++
		if nodes > maxSharingNodes {
			return false
		}
		switch t := v.(type) {
		case string:
			return needleIn(t)
		case map[string]any:
			contains := false
			for k, e := range t {
				if needleIn(k) {
					contains = true
				}
				if walk(e) {
					contains = true
				}
			}
			if contains {
				mergeSharing(&out, sharingDeclOf(t))
			}
			return contains
		case []any:
			contains := false
			for _, e := range t {
				if walk(e) {
					contains = true
				}
			}
			return contains
		}
		return false
	}
	walk(root)
	out.finalise()
	return out
}

// SharingGrantsForNeedle reports whether an ancestor
// object of needle in body declares itself public or
// shared with accessed — public is also reported for a
// parser-ambiguous JSON body (duplicate keys / trailing
// data), which must downgrade rather than confirm: the
// response-proof form of
// the check (oracle.Judge applies it internally;
// verify-action's response proof applies it to the
// admin baseline and low-privilege bodies, lane AL
// 2026-12-24). A public/shared sibling elsewhere in
// the body does not count.
func SharingGrantsForNeedle(body, needle, accessed string) (public, shared bool) {
	return sharingForNeedle(body, needle).grants(accessed)
}

// SharingGrants reports whether any object in body
// declares itself public or shared with accessed. It is
// the markerless-delete form of the check: the proof
// there is a composite fragment, not a needle string,
// so no ancestor can be singled out and any declaration
// in the owner view downgrades (conservative: a shared
// sibling costs a finding, never creates one).
func SharingGrants(body, accessed string) (public, shared bool) {
	return sharingAnywhere(body).grants(accessed)
}

// SharingWriteGrants is SharingGrants for a delete: an
// explicitly read-only share does not downgrade it.
func SharingWriteGrants(body, accessed string) (public, shared bool) {
	return sharingAnywhere(body).grantsWrite(accessed)
}

func sharingAnywhere(body string) sharingDecl {
	if len(body) > maxSharingBodyBytes {
		return sharingDecl{}
	}
	if jsonAmbiguousBody(body) {
		return sharingDecl{Ambiguous: true, Public: true, PublicWrite: true}
	}
	root, err := parseSharingBody(body)
	if err != nil {
		return sharingDecl{}
	}
	var out sharingDecl
	nodes := 0
	var walk func(v any)
	walk = func(v any) {
		nodes++
		if nodes > maxSharingNodes {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			mergeSharing(&out, sharingDeclOf(t))
			for _, e := range t {
				walk(e)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(root)
	out.finalise()
	return out
}

func mergeSharing(dst *sharingDecl, src sharingDecl) {
	dst.Ambiguous = dst.Ambiguous || src.Ambiguous
	dst.Public = dst.Public || src.Public
	dst.PublicWrite = dst.PublicWrite || src.PublicWrite
	dst.Names = append(dst.Names, src.Names...)
	dst.WriteNames = append(dst.WriteNames, src.WriteNames...)
	dst.Denied = append(dst.Denied, src.Denied...)
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:1]
	for _, s := range in[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

// normaliseSharingKey folds key spellings:
// shared_with / sharedWith / shared-with -> sharedwith.
// Unicode spellings fold too (lane V second pass,
// 2026-12-29): a zero-width or fullwidth
// "visibility" key, and a fullwidth "public" word,
// are the declaration a reader sees — plain ToLower
// let them confirm as private.
func normaliseSharingKey(k string) string {
	return strings.NewReplacer("_", "", "-", "", " ", "").
		Replace(foldIdentityLabel(k))
}

// visibilityDecl classifies a visibility/audience word:
// public for read, and whether the grant is write-capable
// or capability-unstated. Explicitly read-only forms
// (public_read, anyone_can_view, world_readable) are
// public-read only.
func visibilityDecl(word string) (public, publicWrite bool) {
	switch normaliseSharingKey(word) {
	case "publicread", "anyonecanview", "anyonecanread",
		"worldreadable", "publiclyvisible", "publicview",
		// Any-authenticated-user visibility is public
		// for read: B receiving it is by design, not
		// BOLA. It grants no write (review 2026-12-26).
		"authenticated", "allusers", "registeredusers",
		"loggedinusers", "anyauthenticateduser",
		// Org/team-scoped visibility (review
		// 2026-12-27): membership cannot be proven or
		// refuted from the body, so it downgrades like
		// authenticated visibility instead of confirming.
		"organization", "organisation", "org", "team",
		"workspace", "internal", "members", "teammembers",
		"organizationmembers", "organisationmembers",
		// Review 2026-12-30 spellings: anonymous/guest
		// read, org-scoped domain/company/tenant/staff,
		// and the explicit read-only public form.
		"anonymous", "guest", "guests", "domain",
		"company", "companywide", "enterprise", "tenant",
		"staff", "employees", "allemployees",
		"publicreadonly", "readonlypublic":
		return true, false
	case "public", "anyone", "everyone", "link",
		"anyonewithlink", "anyonewiththelink",
		"publiclink", "open", "publicaccess",
		"anyonecanedit", "unlistedpublic",
		// Review 2026-12-26 spellings.
		"world", "global", "linksharing",
		"sharedwitheveryone", "visibletoeveryone",
		// Review 2026-12-30: capability unstated.
		"unrestricted":
		return true, true
	}
	return false, false
}

// truthySharingValue is truthyValue plus json.Number
// (the sharing parse uses UseNumber). A numeric flag is
// truthy when non-zero (1.0 and 2 are flags APIs emit,
// not only 1), and the string forms include the
// form-style "on"/"enabled" (review 2026-12-30).
func truthySharingValue(v any) bool {
	switch t := v.(type) {
	case json.Number:
		f, err := t.Float64()
		return err == nil && f != 0
	case string:
		switch normaliseSharingKey(t) {
		case "true", "yes", "1", "on", "enabled", "y", "t":
			return true
		}
		return false
	}
	return truthyValue(v)
}

// falsySharingValue reports an explicitly false flag:
// false, 0, "false"/"no"/"off". Absent/null is not
// falsy — is_private must say so to declare the object
// not private (review 2026-12-30).
func falsySharingValue(v any) bool {
	switch t := v.(type) {
	case bool:
		return !t
	case json.Number:
		f, err := t.Float64()
		return err == nil && f == 0
	case string:
		switch normaliseSharingKey(t) {
		case "false", "no", "0", "off", "n", "f":
			return true
		}
	}
	return false
}

// sharingDeclOf extracts the sharing declaration one
// JSON object makes about itself.
func sharingDeclOf(obj map[string]any) sharingDecl {
	var out sharingDecl
	for k, v := range obj {
		switch normaliseSharingKey(k) {
		case "visibility", "accesslevel",
			"sharingmode", "sharemode", "audience":
			// A word, or a list of words
			// ("visibility":["public"]).
			words := []string{}
			switch t := v.(type) {
			case string:
				words = append(words, t)
			case []any:
				for _, e := range t {
					if str, ok := e.(string); ok {
						words = append(words, str)
					}
				}
			}
			for _, word := range words {
				pub, pubWrite := visibilityDecl(word)
				out.Public = out.Public || pub
				out.PublicWrite = out.PublicWrite || pubWrite
			}
		case "meta", "metadata":
			// A declaration nested in an ancestor's
			// meta object ({"data":{...},"meta":
			// {"shared_with":["bob"]}}) describes the
			// proof object as surely as a top-level
			// one (review 2026-12-26). Ancestor-only
			// still applies: a sibling's meta is never
			// an ancestor of the needle.
			if t, ok := v.(map[string]any); ok {
				mergeSharing(&out, sharingDeclOf(t))
			}
		case "sharing", "access", "privacy", "privacysettings",
			"sharingsettings":
			// Nested declaration object, or access
			// spelled as a visibility word.
			switch t := v.(type) {
			case map[string]any:
				mergeSharing(&out, sharingDeclOf(t))
				// Inside a sharing/access object a
				// users/people/accounts list names
				// the sharees ({"sharing":{"users":
				// ["bob"]}}); at the top level those
				// keys are too generic to read that
				// way (2026-12-25 lane A).
				for nk, nv := range t {
					switch normaliseSharingKey(nk) {
					case "users", "people", "accounts",
						"identities", "userids":
						collectSharingNames(nv, &out, true)
					}
				}
			case string:
				pub, pubWrite := visibilityDecl(t)
				out.Public = out.Public || pub
				out.PublicWrite = out.PublicWrite || pubWrite
			case []any:
				// {"sharing":["bob"]}: a bare sharee list.
				collectSharingNames(t, &out, true)
			}
		case "linksharingenabled", "linksharing",
			// Lane C: anyone-with-the-link boolean
			// spellings declare the same grant.
			"anyonewithlink", "anyonewiththelink",
			"linkaccessenabled", "sharelinkenabled",
			"publiclinkenabled":
			if truthySharingValue(v) {
				out.Public = true
				out.PublicWrite = true
			}
		case "ispublic", "public", "publiclyvisible",
			"sharedpublicly", "issharedpublicly",
			"ispubliclyaccessible", "publiclyaccessible",
			"anyonecanedit", "publicwrite", "publiceditable",
			// Review 2026-12-30 boolean spellings.
			"allowpublicaccess", "publicaccessenabled",
			"sharedwithall", "opentoall":
			if truthySharingValue(v) {
				out.Public = true
				out.PublicWrite = true
			}
		case "publicread", "anyonecanview", "anyonecanread",
			"worldreadable", "publicview", "ispublicread",
			"visibletoall", "visibletoeveryone":
			// Explicitly read-only public forms as
			// boolean keys: public-read legitimises a
			// read, never a write/delete.
			if truthySharingValue(v) {
				out.Public = true
			}
		case "isprivate", "private", "isrestricted", "restricted":
			// Explicitly not private/restricted is a
			// public-read declaration (a public gist is
			// readable by anyone, editable only by its
			// owner), so it downgrades a read, never a
			// delete (review 2026-12-30).
			if falsySharingValue(v) {
				out.Public = true
			}
		case "ispublished", "published":
			if truthySharingValue(v) {
				out.Public = true
			}
		case "status", "state":
			if str, ok := v.(string); ok {
				switch normaliseSharingKey(str) {
				case "published", "public":
					out.Public = true
				}
			}
		case "viewers", "canview", "canread",
			"readonlyusers", "commenters", "sharedviewers",
			"readers", "viewerids", "canviewusers",
			// Review 2026-12-26 read-only spellings.
			"visibleto", "viewableby", "viewerslist",
			"readerslist":
			collectSharingNames(v, &out, false)
		case "editors", "canedit", "canwrite", "candelete",
			"sharededitors", "writers", "editorids",
			"caneditusers",
			"editableby", "editorslist", "writerslist":
			collectSharingNames(v, &out, true)
		case "sharedwith", "sharedto", "collaborators",
			"members", "grantees",
			"sharedusers", "accesslist", "acl",
			"permissions", "grants", "accessgrants",
			"participants", "sharedwithusers",
			"allowedusers", "authorizedusers",
			"authorisedusers", "sharedwithids",
			"shareduserids", "grantedusers",
			"sharedwithuserids", "grantedto",
			"sharedtousers", "accesscontrol",
			"accesscontrols", "collaboratorids",
			"collaboratorid", "sharedwithpeople",
			"sharedpeople", "sharedaccounts",
			// Review 2026-12-26 spellings.
			"sharewith", "sharedwithuser", "sharedwithid",
			"collaborator", "allowed", "permittedusers",
			"accessusers", "grantedtousers", "aclusers",
			"sharees", "recipients", "accessibleby",
			"accessibleto", "userswithaccess",
			"peoplewithaccess", "participantids",
			"sharedids":
			// A declaration object nested under an ACL
			// key ({"access_control":{"shared_with":
			// ["bob"]}}, {"permissions":{"visibility":
			// "public"}}) declares as surely as a
			// top-level one; collectSharingNames alone
			// invented a sharee named after the inner
			// key (review 2026-12-30).
			if t, ok := v.(map[string]any); ok {
				mergeSharing(&out, sharingDeclOf(t))
			}
			// Capability unstated: ambiguous, counts as
			// a write grant unless an entry bounds it.
			collectSharingNames(v, &out, true)
		case "deniedusers", "blockedusers", "revokedusers",
			"removedcollaborators", "denied", "blocklist",
			"denylist", "excludedusers", "bannedusers",
			"revokedcollaborators":
			collectDeniedNames(v, &out)
		}
	}
	return out
}

// grantCapability classifies a role/access/effect word:
// -1 no grant (none/revoked/pending/deny...), 0
// read-only (viewer/read/commenter), 1 write-capable
// or unstated.
func grantCapability(word string) int {
	switch normaliseSharingKey(word) {
	case "none", "noaccess", "denied", "deny", "revoked",
		"removed", "pending", "invited", "invitepending",
		"expired", "blocked", "suspended", "inactive",
		"disabled", "rejected", "declined", "false", "no":
		return -1
	case "viewer", "view", "read", "readonly", "commenter",
		"comment", "observer", "reader", "canview",
		"canread", "viewonly", "readaccess":
		return 0
	}
	return 1
}

// capabilityWords classifies a capability word list
// (permissions/scopes/roles array): a deny/none/revoked
// word vetoes the whole list, otherwise the strongest
// grant wins. A list with no recognised grant word is
// read-only at most — it bounds, never widens.
func capabilityWords(words []string) int {
	capability := 0
	for _, w := range words {
		switch normaliseSharingKey(w) {
		case "write", "edit", "delete", "admin", "owner",
			"editor", "full", "fullaccess", "all", "*",
			"manage", "creator":
			capability = 1
		default:
			if c := grantCapability(w); c < 0 {
				return -1
			} else if c > capability && isKnownGrantWord(w) {
				capability = c
			}
		}
	}
	return capability
}

// isKnownGrantWord reports whether grantCapability's
// verdict on word is a stated grant rather than its
// unstated default.
func isKnownGrantWord(word string) bool {
	switch normaliseSharingKey(word) {
	case "viewer", "view", "read", "readonly", "commenter",
		"comment", "observer", "reader", "canview",
		"canread", "viewonly", "readaccess",
		"editor", "admin", "owner", "write", "edit",
		"delete", "full", "manage":
		return true
	}
	return false
}

// entryCapability reads the bounding fields of one
// sharing entry ({"username":"bob","role":"viewer"},
// {"principal":"bob","effect":"deny"}). The most
// restrictive stated field wins.
func entryCapability(t map[string]any) int {
	capability := 1
	bound := func(c int) {
		if c < capability {
			capability = c
		}
	}
	for k, e := range t {
		switch normaliseSharingKey(k) {
		case "role", "access", "permission", "level",
			"effect", "status", "state", "granttype",
			"accesstype", "capability":
			switch val := e.(type) {
			case string:
				bound(grantCapability(val))
			case []any:
				var words []string
				for _, a := range val {
					if str, ok := a.(string); ok {
						words = append(words, str)
					}
				}
				bound(capabilityWords(words))
			}
		case "permissions", "scopes", "capabilities", "roles":
			switch val := e.(type) {
			case string:
				bound(capabilityWords([]string{val}))
			case []any:
				var words []string
				for _, a := range val {
					if str, ok := a.(string); ok {
						words = append(words, str)
					}
				}
				bound(capabilityWords(words))
			}
		case "revoked", "denied", "blocked", "expired":
			if truthySharingValue(e) {
				capability = -1
			}
		case "active", "enabled":
			if b, ok := e.(bool); ok && !b {
				capability = -1
			}
		case "canedit", "canwrite", "candelete",
			"editable", "writable":
			if b, ok := e.(bool); ok && !b {
				bound(0)
			}
		case "canview", "canread":
			if b, ok := e.(bool); ok && !b {
				capability = -1
			}
		case "readonly":
			if truthySharingValue(e) {
				bound(0)
			}
		case "action", "actions":
			// ACL-style bounding ({"principal":"bob",
			// "effect":"allow","action":"read"}): a
			// read action legitimises a read, not a
			// delete. The strongest stated action
			// wins; an unrecognised action word
			// bounds nothing.
			var words []string
			switch val := e.(type) {
			case string:
				words = append(words, val)
			case []any:
				for _, a := range val {
					if str, ok := a.(string); ok {
						words = append(words, str)
					}
				}
			}
			strongest := 1
			for i, w := range words {
				if c := grantCapability(w); i == 0 || c > strongest {
					strongest = c
				}
			}
			if len(words) > 0 {
				bound(strongest)
			}
		case "expiresat", "validuntil", "expiry", "expires":
			if str, ok := e.(string); ok && expiryPast(str) {
				capability = -1
			}
			// Epoch-seconds expiry: a value already
			// past in seconds is past in any unit;
			// a millisecond value stays future-dated
			// read as seconds, so it bounds nothing
			// (safe direction).
			if n, ok := e.(json.Number); ok {
				if secs, err := n.Int64(); err == nil &&
					secs > 0 && secs < time.Now().Unix() {
					capability = -1
				}
			}
		}
	}
	return capability
}

// expiryPast reports whether an expiry timestamp is
// parseable and already past. Unparseable values bound
// nothing.
func expiryPast(s string) bool {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Before(time.Now())
		}
	}
	return false
}

// collectSharingNames reads a sharing list in its common
// spellings: ["bob"], [{"username":"bob","role":"editor"}],
// "bob", "bob,carol", [123], {"bob":"editor"},
// {"edges":[{"node":{"username":"bob"}}]}. write says
// the list itself is write-capable (editors) or unstated;
// an entry bounding itself to viewer/none narrows it.
func collectSharingNames(v any, out *sharingDecl, write bool) {
	add := func(name string, capability int) {
		name = normaliseShareeName(name)
		switch name {
		case "":
			return
		case "*", "everyone", "anyone", "public", "all":
			if capability >= 0 {
				out.Public = true
				if write && capability > 0 {
					out.PublicWrite = true
				}
			}
			return
		}
		if capability < 0 {
			out.Denied = append(out.Denied, name)
			return
		}
		out.Names = append(out.Names, name)
		if write && capability > 0 {
			out.WriteNames = append(out.WriteNames, name)
		}
	}
	var collect func(v any)
	collect = func(v any) {
		switch t := v.(type) {
		case string:
			// Comma/semicolon lists keep multi-word
			// names intact; a bare string splits on
			// whitespace/pipe ("bob carol").
			sep := func(r rune) bool { return r == ',' || r == ';' }
			if !strings.ContainsAny(t, ",;") {
				sep = func(r rune) bool {
					return r == ' ' || r == '\t' || r == '|'
				}
			}
			for _, name := range strings.FieldsFunc(t, sep) {
				add(name, 1)
			}
		case json.Number:
			if name, ok := numberName(t); ok {
				add(name, 1)
			}
		case float64:
			if t == float64(int64(t)) {
				add(strconv.FormatInt(int64(t), 10), 1)
			}
		case []any:
			for _, e := range t {
				collect(e)
			}
		case map[string]any:
			capability := entryCapability(t)
			named := false
			for k, e := range t {
				switch normaliseSharingKey(k) {
				case "label", "id", "userid", "username", "email",
					"name", "user", "principal", "accountid",
					"memberid", "identity", "uid", "subject",
					// Review 2026-12-26 entry identities;
					// without these the entry invented a
					// sharee named after the key itself.
					"principalid", "account", "member",
					"grantee", "sharee", "recipient",
					"login", "handle":
					switch id := e.(type) {
					case string:
						add(id, capability)
						named = true
					case json.Number:
						if name, ok := numberName(id); ok {
							add(name, capability)
							named = true
						}
					case float64:
						if id == float64(int64(id)) {
							add(strconv.FormatInt(int64(id), 10), capability)
							named = true
						}
					case map[string]any:
						// {"user":{"username":"bob",...}}
						collect(id)
						named = true
					}
				}
			}
			if named {
				return
			}
			for k, e := range t {
				switch normaliseSharingKey(k) {
				case "role", "access", "permission", "effect",
					"status", "state", "level":
					continue
				case "edges", "node", "nodes", "users", "items",
					"data", "results", "members", "accounts",
					"identities", "list":
					// Structural wrapper, not an identity:
					// {"edges":[{"node":{...}}]} must not
					// invent a sharee named "edges".
					collect(e)
				default:
					// {"bob":"editor"}: keys are the
					// identities, values their capability.
					switch val := e.(type) {
					case string:
						add(k, grantCapability(val))
					case bool:
						if val {
							add(k, 1)
						} else {
							add(k, -1)
						}
					case map[string]any:
						add(k, entryCapability(val))
					case []any:
						// {"bob":["read"]} vs ["read","delete"];
						// a deny/revoked word vetoes the list.
						var words []string
						for _, a := range val {
							if str, ok := a.(string); ok {
								words = append(words, str)
							}
						}
						add(k, capabilityWords(words))
					default:
						add(k, 1)
					}
				}
			}
		}
	}
	collect(v)
}

// collectDeniedNames reads a denied/blocked list: names
// only, never a public grant ("everyone" denied is a
// veto on everyone, stored as "*").
func collectDeniedNames(v any, out *sharingDecl) {
	var tmp sharingDecl
	collectSharingNames(v, &tmp, false)
	out.Denied = append(out.Denied, tmp.Names...)
	out.Denied = append(out.Denied, tmp.Denied...)
	if tmp.Public {
		out.Denied = append(out.Denied, "*")
	}
}

// normaliseShareeName folds a sharee spelling to the
// identity label it names: case/space, "@bob" mentions
// and "users/bob" resource names. An email stays an
// email — it does not bind a bare label.
func normaliseShareeName(name string) string {
	// Fold first: a sharee spelled with format
	// characters, fullwidth or lookalikes is still that
	// sharee (review 2026-12-29); plain ToLower let a
	// shared object confirm as BOLA.
	name = foldIdentityLabel(name)
	name = strings.TrimPrefix(name, "@")
	for _, prefix := range []string{
		"users/", "user/", "accounts/", "principals/",
		"user:", "users:",
	} {
		if rest, ok := strings.CutPrefix(name, prefix); ok &&
			rest != "" && !strings.Contains(rest, "/") {
			return rest
		}
	}
	return name
}

// numberName renders an integral JSON number as the
// identity label it names, preserving snowflake ids
// exactly. Non-integral numbers name nobody.
func numberName(n json.Number) (string, bool) {
	if i, err := n.Int64(); err == nil {
		return strconv.FormatInt(i, 10), true
	}
	if f, err := n.Float64(); err == nil &&
		f == float64(int64(f)) && f < 9e15 && f > -9e15 {
		return strconv.FormatInt(int64(f), 10), true
	}
	// Integral literal beyond int64: keep it verbatim.
	s := n.String()
	if !strings.ContainsAny(s, ".eE") {
		return s, true
	}
	return "", false
}

// containsFold is strings.Contains with unicode case
// folding: a case-variant marker/private-value spelling
// still binds its sharing declaration.
func containsFold(s, needle, lowerNeedle string) bool {
	if strings.Contains(s, needle) {
		return true
	}
	return strings.Contains(strings.ToLower(s), lowerNeedle)
}

// sharingNeedleIn reports whether one JSON string (or
// key) carries the needle in any spelling the proof
// itself accepts: raw/case-variant, percent/entity/
// literal-escaped/fullwidth (the control matcher), a
// whole-value base64/hex encoding, or a base64/hex
// blob wrapping the needle with other data (the form
// bodyMarkers decodes to confirm a canary). The old
// raw-substring check missed every encoded form, so a
// shared/public object serving its marker or private
// value encoded confirmed as BOLA (2026-12-25 lane A).
// Token decoding is budgeted across the whole walk.
func sharingNeedleIn(t, needle, lowerNeedle string,
	matcher valueMatcher, tokenBudget *int) bool {
	if containsFold(t, needle, lowerNeedle) {
		return true
	}
	// Every encoded spelling is at least as long as the
	// needle, so a shorter string cannot carry it.
	if len(t) < len(needle) {
		return false
	}
	if matcher.controlContains(t) {
		return true
	}
	for i := 0; i < len(t) && *tokenBudget > 0; {
		if !isEncodedTokenByte(t[i]) {
			i++
			continue
		}
		j := i
		for j < len(t) && isEncodedTokenByte(t[j]) {
			j++
		}
		token := t[i:j]
		i = j
		if len(token) < 16 || len(token) > 8192 {
			continue
		}
		*tokenBudget -= len(token)
		for _, raw := range decodeEncodedToken(token) {
			if containsFold(string(raw), needle, lowerNeedle) {
				return true
			}
		}
	}
	return false
}

// sharingNameHash binds a sharee name without storing
// it: snapshots travel into evidence packs, and a
// sharing list can carry emails.
func sharingNameHash(name string) string {
	sum := sha256.Sum256([]byte(foldIdentityLabel(name)))
	return hex.EncodeToString(sum[:])
}
