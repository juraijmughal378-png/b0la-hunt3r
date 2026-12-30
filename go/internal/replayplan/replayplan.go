// Package replayplan drafts an authz-matrix plan from
// recorded owner exchanges, entirely offline. It turns
// every object-like URL the owner was seen touching
// (a path carrying an id segment) into the standard
// check set for that object: one read check plus PUT,
// PATCH and DELETE write checks against the same URL
// (trailing custom actions and recorded QUERY reads
// draft as their own checks — see replayplan_actions.go),
// each write carrying a PUT restore that re-plants the
// canary marker. A recorded GraphQL exchange drafts
// instead as a single check against its endpoint: a
// query operation becomes a read check replayed as
// POST with the query envelope in read_body, and a
// mutation operation becomes a write check with the
// mutation envelope in write_body, snapshotted through
// a recorded query to the same endpoint when one exists
// — a mutation is never drafted as a read leg.
//
// The output is a draft, not a runnable plan: write
// bodies are placeholders the operator must adapt to
// the target's real fields, and marker_file is left
// empty for the operator to fill in. Draft itself
// never touches the network or the filesystem.
package replayplan

import (
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// DraftCheck mirrors one authz-matrix plan check, with
// the same JSON tags as the plan format the runner and
// planlint consume, so a drafted plan marshals straight
// into a plan file's "checks" array.
type DraftCheck struct {
	Name          string `json:"name"`
	Kind          string `json:"kind,omitempty"` // "write" (default when empty) or "read"
	ReadURL       string `json:"read_url"`
	ReadMethod    string `json:"read_method,omitempty"` // POST for a GraphQL query snapshot; GET when empty
	ReadBody      string `json:"read_body,omitempty"`   // GraphQL query envelope; never a mutation
	WriteMethod   string `json:"write_method"`
	WriteURL      string `json:"write_url"`
	WriteBody     string `json:"write_body,omitempty"`
	RestoreMethod string `json:"restore_method,omitempty"` // defaults to PUT in the runner
	RestoreURL    string `json:"restore_url,omitempty"`
	RestoreBody   string `json:"restore_body,omitempty"`
	MarkerFile    string `json:"marker_file,omitempty"`
}

// Placeholder bodies for drafted write checks. The
// write body must never contain the marker placeholder
// (the marker is only ever sent as the owner, in the
// restore); the restore body re-plants it so a later
// owner read can prove whether the write landed.
const (
	placeholderWriteBody   = `{"title":"b0la-hunt3r-draft"}`
	placeholderRestoreBody = `{"title":"{{marker}}"}`
)

// writeMethods is the fixed write-check set drafted
// for every object, in emission order.
var writeMethods = []string{"PUT", "PATCH", "DELETE"}

// authSegments are path-segment words that mark a
// login/auth endpoint. Such URLs are never drafted:
// replaying writes against them tests the login flow,
// not object ownership, and can lock the owner account.
var authSegments = map[string]bool{
	"auth": true, "oauth": true, "oauth2": true,
	"login": true, "logout": true,
	"signin": true, "signup": true,
	"register": true, "registration": true,
	"token": true, "refresh": true,
	"password": true, "passwd": true,
	"sso": true, "saml": true, "oidc": true,
	"forgot": true, "reset": true, "verify": true,
	"otp": true, "mfa": true, "totp": true, "magic": true,
	// Wave 29: session/2FA/CSRF endpoints are auth
	// surface too — a drafted DELETE on /session/{id}
	// logs the owner out, it does not test ownership.
	"session": true, "2fa": true, "twofactor": true,
	"csrf": true, "xsrf": true, "captcha": true,
	"webauthn": true, "passkey": true,
	// Wave 20BD: OAuth/OIDC endpoints spelled without
	// an "oauth" segment are auth surface too.
	"authorize": true, "authorization": true,
	"revoke": true, "introspection": true,
	"userinfo": true, "jwks": true, "openid": true,
	// Review 2026-12-29: the plain authentication
	// spellings drafted write checks on the auth
	// endpoint itself.
	"authenticate": true, "authentication": true,
	"logon": true, "logoff": true, "signout": true,
	// Auth-surface vocabulary (2026-12-29b).
	"recovery": true, "passwordless": true,
	"passkeys": true, "credential": true,
	"credentials": true, "activation": true,
	// Biometric/FIDO surface (2026-12-29c).
	"biometric": true, "biometrics": true,
	"fido": true, "fido2": true, "faceid": true,
	"touchid": true, "yubikey": true,
}

// Draft builds draft checks from the owner's recorded
// exchanges. Only exchanges whose IdentityLabel equals
// ownerLabel are considered (an empty ownerLabel drafts
// nothing). An exchange contributes when its URL path
// contains an id segment — numeric, UUID, or a long
// token — and is not a login/auth path, or when it is a
// recorded GraphQL exchange carrying exactly one query
// or mutation operation (see replayplan_graphql.go for
// the strict classification and its refusals).
//
// For each distinct object URL template (id segments
// replaced by {id}) Draft emits, in order, a read check
// and PUT/PATCH/DELETE write checks, keeping the first
// concrete URL seen for that template. Deduplication is
// by check method + URL template, so the owner reading
// and later updating /api/notes/42, or reading
// /api/notes/43, still yields one set of four checks.
// Output order is deterministic for a given input:
// templates in first-seen order, checks in
// read/PUT/PATCH/DELETE order within a template. Check
// names are derived from the path ("put-notes-{id}");
// when two templates would produce the same name, later
// ones gain a -2, -3, … suffix so names stay unique.
func Draft(exchanges []models.Exchange, ownerLabel string) []DraftCheck {
	checks := []DraftCheck{}
	if ownerLabel == "" {
		return checks
	}
	seen := map[string]bool{}             // method + " " + URL template
	firstObjectURL := map[string]string{} // template -> first concrete object URL
	usedNames := map[string]bool{}
	// Snapshot pool for GraphQL write checks: every
	// recorded owner query, so a mutation can pair with
	// a query recorded after it (or deduplicated into an
	// earlier read check) instead of ever reading
	// through the mutation itself.
	var gqlQueries []*gqlOperation
	for _, ex := range exchanges {
		if ex.IdentityLabel != ownerLabel {
			continue
		}
		if op, intent := classifyGraphQL(ex); intent && op != nil && op.kind == "query" {
			gqlQueries = append(gqlQueries, op)
		}
	}
	for _, ex := range exchanges {
		if ex.IdentityLabel != ownerLabel {
			continue
		}
		if op, intent := classifyGraphQL(ex); intent {
			// A GraphQL-carrying exchange drafts only as
			// GraphQL (or not at all when refused): REST
			// PUT/PATCH/DELETE checks against its URL
			// would test the transport, not the object.
			if op == nil || seen[op.dedupeKey()] {
				continue
			}
			seen[op.dedupeKey()] = true
			checks = append(checks, op.draftCheck(usedNames, gqlQueries))
			continue
		}
		cleaned := cleanDraftURL(ex.URL)
		// Custom actions (2026-12-21): a trailing segment
		// after the last id is classified, never drafted
		// as part of the object URL. Auth segments refuse
		// the whole exchange inside splitTrailingAction.
		action, actionSegment, objectURL, ok := splitTrailingAction(cleaned)
		if !ok {
			continue
		}
		template, resource, ok := objectTemplate(objectURL)
		if !ok {
			continue
		}
		recordedMethod := strings.ToUpper(strings.TrimSpace(ex.Method))
		// Concrete-object binding: action/QUERY checks
		// only for the first concrete object of the
		// template, the one the object set drafts from.
		if _, ok := firstObjectURL[template]; !ok {
			firstObjectURL[template] = objectURL
		}
		sameObject := firstObjectURL[template] == objectURL
		// Draft the action segment as recorded
		// (export.json, export;format=pdf), not the
		// normalised word, and keep the sanitised
		// query (export?format=pdf): dropping either
		// replays a different request than recorded.
		// cleanDraftURL already stripped credential
		// and carrier parameters from that query
		// (wave 7A).
		actionURL := objectURL + "/" +
			strings.ReplaceAll(actionSegment, " ", "%20")
		if u, err := url.Parse(cleaned); err == nil && u.RawQuery != "" {
			actionURL += "?" + u.RawQuery
		}
		// Recorded-method direction only: never invent
		// a POST share from a GET recording, never fall
		// back to GET export from a POST/unsafe QUERY.
		if sameObject && action != "" && readLikeActions[action] &&
			(recordedMethod == "GET" || recordedMethod == "" || recordedMethod == "QUERY") &&
			!seen["ACTION-READ "+action+" "+template] {
			method := "GET"
			body := ""
			emit := true
			if recordedMethod == "QUERY" {
				if b := sanitizedQueryBody(ex.RequestBody); b != "" || strings.TrimSpace(ex.RequestBody) == "" {
					method, body = "QUERY", b
				} else {
					emit = false
				}
			}
			if emit {
				seen["ACTION-READ "+action+" "+template] = true
				checks = append(checks, DraftCheck{
					Name:       uniqueName("read-"+resource+"-"+action+"-{id}", usedNames),
					Kind:       "read",
					ReadMethod: method,
					ReadURL:    actionURL,
					ReadBody:   body,
				})
			}
		}
		if sameObject && action != "" && stateLikeActions[action] &&
			(recordedMethod == "POST" || recordedMethod == "PUT" || recordedMethod == "PATCH") &&
			!seen["ACTION-WRITE "+action+" "+template] {
			seen["ACTION-WRITE "+action+" "+template] = true
			checks = append(checks, DraftCheck{
				Name:          uniqueName("post-"+resource+"-"+action+"-{id}", usedNames),
				Kind:          "write",
				ReadURL:       objectURL,
				WriteMethod:   "POST",
				WriteURL:      actionURL,
				WriteBody:     placeholderWriteBody,
				RestoreMethod: "PUT",
				RestoreURL:    objectURL,
				RestoreBody:   placeholderRestoreBody,
			})
		}
		// QUERY surface (WSTG APIT-02): a recorded QUERY
		// on the object URL drafts one extra QUERY read
		// check with the sanitised filter body, beside
		// the standard set. An unsafe body drafts none.
		if sameObject && action == "" && recordedMethod == "QUERY" &&
			!seen["QUERY "+template] {
			if b := sanitizedQueryBody(ex.RequestBody); b != "" || strings.TrimSpace(ex.RequestBody) == "" {
				seen["QUERY "+template] = true
				checks = append(checks, DraftCheck{
					Name:       uniqueName("query-"+resource+"-{id}", usedNames),
					Kind:       "read",
					ReadMethod: "QUERY",
					ReadURL:    objectURL,
					ReadBody:   b,
				})
			}
		}
		// The read check keys on GET; if this template
		// was already drafted, all four checks exist.
		if seen["GET "+template] {
			continue
		}
		seen["GET "+template] = true
		checks = append(checks, DraftCheck{
			Name:    uniqueName("read-"+resource+"-{id}", usedNames),
			Kind:    "read",
			ReadURL: objectURL,
		})
		for _, method := range writeMethods {
			seen[method+" "+template] = true
			body := placeholderWriteBody
			if method == "DELETE" {
				body = ""
			}
			checks = append(checks, DraftCheck{
				Name:          uniqueName(strings.ToLower(method)+"-"+resource+"-{id}", usedNames),
				Kind:          "write",
				ReadURL:       objectURL,
				WriteMethod:   method,
				WriteURL:      objectURL,
				WriteBody:     body,
				RestoreMethod: "PUT",
				RestoreURL:    objectURL,
				RestoreBody:   placeholderRestoreBody,
			})
		}
	}
	return checks
}

// objectTemplate parses rawURL and, when its path is
// object-like, returns the dedupe template (scheme and
// host lower-cased, every id segment replaced by {id},
// query kept verbatim) and the resource name used for
// check names: the slug of the last non-id segment
// before the last id segment ("notes" for
// /api/users/7/notes/42), or "object" when there is
// none. ok is false for unparseable URLs, login/auth
// paths, and paths with no id segment.
func objectTemplate(rawURL string) (template, resource string, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Path == "" {
		return "", "", false
	}
	// Only http/https (or a relative recording) can be
	// replayed; drafting write checks for ftp/file/ws/
	// javascript URLs puts un-runnable, out-of-scope
	// targets in the plan file (wave 29).
	switch strings.ToLower(u.Scheme) {
	case "", "http", "https":
	default:
		return "", "", false
	}
	var segments []string
	for _, seg := range strings.Split(u.Path, "/") {
		if seg != "" {
			segments = append(segments, seg)
		}
	}
	lastID := -1
	for i, seg := range segments {
		if isAuthSegment(seg) {
			return "", "", false
		}
		// Lane N: an invite/share link carries its
		// credential in the path (/invite/<token>,
		// /share/<token>). Drafting read+PUT/PATCH/
		// DELETE against it both leaks the token into
		// the saved plan and plans writes on a bearer
		// link, not an owned object. A numeric invite
		// resource (/invites/42) and a trailing share
		// action (/notes/42/share) stay draftable:
		// only a long token after the prefix refuses.
		if i+1 < len(segments) {
			switch strings.Join(segmentWords(seg), "") {
			case "invite", "invitation", "share",
				"publiclink", "downloadlink":
				next := segments[i+1]
				if len(next) >= 20 && isIDSegment(next) {
					return "", "", false
				}
			}
		}
		if isIDSegment(seg) {
			lastID = i
		}
	}
	if lastID < 0 {
		return "", "", false
	}
	resource = "object"
	for i := lastID - 1; i >= 0; i-- {
		if !isIDSegment(segments[i]) {
			if slug := slugify(segments[i]); slug != "" {
				resource = slug
			}
			break
		}
	}
	parts := make([]string, len(segments))
	for i, seg := range segments {
		if isIDSegment(seg) {
			parts[i] = "{id}"
		} else {
			parts[i] = seg
		}
	}
	var b strings.Builder
	scheme := strings.ToLower(u.Scheme)
	if scheme != "" {
		b.WriteString(scheme)
		b.WriteString("://")
	}
	b.WriteString(canonicalHost(scheme, u.Host))
	b.WriteString("/")
	b.WriteString(strings.Join(parts, "/"))
	if u.RawQuery != "" {
		pairs := strings.Split(u.RawQuery, "&")
		sort.Strings(pairs)
		b.WriteString("?")
		b.WriteString(strings.Join(pairs, "&"))
	}
	return b.String(), resource, true
}

// isAuthSegment reports whether a path segment names a
// login/auth endpoint, matching whole words split on
// '-', '_', '.' and camelCase humps so "auth-callback",
// "reset_password", "login.json" and "resetPassword"
// count but "author" and "tokens" do not. A segment
// that is itself an id is never an auth segment.
func isAuthSegment(seg string) bool {
	if isIDSegment(seg) {
		return false
	}
	words := segmentWords(seg)
	for _, word := range words {
		if authSegments[word] {
			return true
		}
	}
	// "signIn" splits to sign+in; the joined form is the
	// auth word. Only joined forms already in the set
	// count, so "authors" (one word) stays ordinary.
	return authSegments[strings.Join(words, "")]
}

// segmentWords splits a segment into lower-cased words
// on '-', '_', '.', ';', '[', ']', ':' and lower-to-upper
// camel humps. The ';' split catches matrix-parameter
// spellings ("login;jsessionid=…"), the brackets nested
// parameter names ("user[token]") and ':' namespaced
// ones ("ns:token") — wave 20BD. Wave 7A adds space,
// tab, '/', '\\', '=', '&', '?' and '+': a QUERY body
// key spelled " token " or "api/key" names the same
// credential a trimming/splitting server would read,
// so it must strip as sensitive too.
func segmentWords(seg string) []string {
	var words []string
	var cur []rune
	prevLower := false
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for _, r := range seg {
		if r == '-' || r == '_' || r == '.' || r == ';' ||
			r == '[' || r == ']' || r == ':' ||
			r == ' ' || r == '\t' || r == '/' || r == '\\' ||
			r == '=' || r == '&' || r == '?' || r == '+' {
			flush()
			prevLower = false
			continue
		}
		if prevLower && r >= 'A' && r <= 'Z' {
			flush()
		}
		cur = append(cur, r)
		prevLower = r >= 'a' && r <= 'z'
	}
	flush()
	return words
}

// sensitiveQueryWords name credential material when they
// appear as a whole word in a query parameter name.
var sensitiveQueryWords = map[string]bool{
	"token": true, "auth": true, "password": true,
	"passwd": true, "secret": true, "session": true,
	"cookie": true, "credential": true, "credentials": true,
	"signature": true, "sig": true, "jwt": true,
	"bearer": true, "otp": true, "apikey": true,
	"key": true, "private": true,
	// Wave 29: pwd/pass/code/csrf spellings leaked
	// verbatim into drafted plans.
	"pwd": true, "pass": true, "passphrase": true,
	"csrf": true, "xsrf": true, "code": true,
	"passcode": true, "authcode": true,
	"accesstoken": true, "refreshtoken": true,
	"idtoken": true, "clientsecret": true,
	// Wave 20BD: joined spellings and session-id names
	// that leaked verbatim (query and matrix forms).
	"pin": true, "cvv": true, "ssn": true,
	"authorization": true, "authtoken": true,
	"bearertoken": true, "csrftoken": true,
	"xsrftoken": true, "privatekey": true,
	"secretkey": true, "sessionid": true,
	"sessiontoken": true, "jsessionid": true,
	"phpsessid": true,
	// Lane N (2026-12-25): refresh/hmac/hash/digest/
	// nonce/mac values leaked verbatim into drafted
	// plans (query, matrix and QUERY-body forms).
	"refresh": true, "hmac": true, "hash": true,
	"digest": true, "nonce": true, "mac": true,
	// Wallet seed material (2026-12-29c).
	"seedphrase": true, "mnemonic": true,
}

// destructiveCarrierParam reports whether a query or
// matrix parameter is a method-override tunnel or an
// action carrier naming a state-changing action (lane
// BM 2026-12-30). cleanDraftURL stripped only _method
// and action, so method=/method_override=/
// x-*-method-override=/_method[]=DELETE and
// verb/op/cmd/...=delete — spellings mutation already
// classifies destructive — rode into every drafted
// check, read leg included, for a tunnelling stack to
// execute. Override names strip whatever their value
// (as _method always did); action names strip only
// when the value names a write, so type=note stays.
func destructiveCarrierParam(name, value string) bool {
	name = strings.TrimSuffix(strings.TrimSpace(name), "[]")
	name = strings.NewReplacer("_", "-", ".", "-").
		Replace(strings.ToLower(name))
	switch name {
	case "-method", "method", "method-override",
		"http-method-override", "x-http-method-override",
		"x-method-override", "x-http-method",
		"x-original-http-method", "x-original-method",
		"x-method", "x-override-method", "override-method":
		return true
	case "action", "operation", "op", "cmd", "command",
		"verb", "intent", "do", "task", "type", "kind":
		for _, w := range segmentWords(value) {
			switch w {
			case "delete", "remove", "destroy", "wipe",
				"purge", "erase", "transfer", "grant",
				"revoke", "reset", "share", "archive",
				"publish", "duplicate", "clone", "star",
				"pin", "approve", "reject", "restore",
				"undelete", "deactivate", "disable",
				"cancel", "refund", "void", "suspend",
				"promote", "demote", "impersonate",
				"elevate", "ban", "block", "lock",
				"unlock", "kill", "terminate",
				"truncate", "unpublish", "deprovision",
				"expire", "create", "update", "save",
				"edit", "add", "insert", "modify",
				"close", "put", "patch", "post",
				"mutation":
				return true
			}
		}
	}
	return false
}

func sensitiveParam(name string) bool {
	words := segmentWords(name)
	for _, w := range words {
		if sensitiveQueryWords[w] {
			return true
		}
	}
	// Joined spellings ("accessToken" already splits,
	// but "accesstoken"/"authcode" do not).
	return sensitiveQueryWords[strings.Join(words, "")]
}

// cleanDraftURL strips credential material a recording
// may carry in the URL itself — userinfo, sensitive
// query/matrix parameters and the fragment — so a saved
// draft plan never becomes a credential leak. The
// object reference (path, ordinary query) is kept.
func cleanDraftURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	if u.RawQuery != "" {
		// Split pairs manually on '&' AND ';': some
		// stacks treat ';' as a separator, and
		// url.ParseQuery drops a semicolon pair whole,
		// which used to leave "?view=full;token=…"
		// verbatim in the draft (wave 29). A pair whose
		// name cannot be decoded is dropped too — its
		// value cannot be proven non-sensitive.
		var kept []string
		for _, pair := range strings.FieldsFunc(u.RawQuery,
			func(r rune) bool { return r == '&' || r == ';' }) {
			name, value, _ := strings.Cut(pair, "=")
			// Decode repeatedly for detection (wave 18B):
			// a double-percent-encoded name or value
			// (%2574oken, Bearer%2520…) is still read as
			// the credential by a decoding server, and
			// Basic credentials leak exactly like Bearer.
			decoded, ok := repeatedlyUnescape(name, true)
			if !ok || sensitiveParam(decoded) {
				continue
			}
			// Carrier params (_method tunnel, GraphQL
			// operation carriers) and marker/credential
			// values in innocuous-named params never ride
			// a drafted plan (reviewer 2026-12-21).
			switch strings.ToLower(strings.TrimSpace(decoded)) {
			case "_method", "query", "operationname",
				"extensions", "persistedquery", "action":
				continue
			}
			v, ok := repeatedlyUnescape(value, true)
			if !ok || credentialShaped(v) || markerShaped(v) ||
				destructiveCarrierParam(decoded, v) {
				continue
			}
			kept = append(kept, pair)
		}
		u.RawQuery = strings.Join(kept, "&")
	}
	if strings.Contains(u.Path, ";") {
		segs := strings.Split(u.Path, "/")
		for i, seg := range segs {
			parts := strings.Split(seg, ";")
			kept := parts[:1]
			for _, param := range parts[1:] {
				name, value, _ := strings.Cut(param, "=")
				decodedName, nameOK := repeatedlyUnescape(name, false)
				decodedValue, valueOK := repeatedlyUnescape(value, false)
				if nameOK && valueOK && !sensitiveParam(decodedName) &&
					!credentialShaped(decodedValue) && !markerShaped(decodedValue) &&
					!destructiveCarrierParam(decodedName, decodedValue) {
					kept = append(kept, param)
				}
			}
			segs[i] = strings.Join(kept, ";")
		}
		u.Path = strings.Join(segs, "/")
	}
	return u.String()
}

// repeatedlyUnescape percent-decodes s until it stops
// changing (bounded), for credential detection only: the
// drafted URL keeps its recorded encoding, but a value
// that only becomes "Bearer …" or "token" after a second
// decode must still strip (wave 18B). ok is false when a
// decode fails — the value cannot be proven safe.
func repeatedlyUnescape(s string, query bool) (string, bool) {
	for i := 0; i < 4; i++ {
		var decoded string
		var err error
		if query {
			decoded, err = url.QueryUnescape(s)
		} else {
			decoded, err = url.PathUnescape(s)
		}
		if err != nil {
			return "", false
		}
		if decoded == s {
			return s, true
		}
		s = decoded
	}
	// Still changing after the bound (2026-12-28): the
	// value cannot be proven safe, so fail closed
	// instead of reporting the half-decoded form ok —
	// a token name encoded 5+ times rode the draft.
	var decoded string
	var err error
	if query {
		decoded, err = url.QueryUnescape(s)
	} else {
		decoded, err = url.PathUnescape(s)
	}
	if err != nil || decoded != s {
		return "", false
	}
	return s, true
}

// canonicalHost folds host spellings a server treats as
// one authority: case, a trailing dot (with or without a
// port) and a default port (including leading-zero
// spellings). IPv6 literals keep their brackets so
// "[::1]:80" and "[::1]" template identically (wave 29:
// the bracketless form previously split the template).
func canonicalHost(scheme, host string) string {
	host = strings.ToLower(host)
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		return strings.TrimSuffix(host, ".")
	}
	h = strings.TrimSuffix(h, ".")
	if n, err := strconv.Atoi(port); err == nil &&
		(scheme == "https" && n == 443 || scheme == "http" && n == 80) {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return net.JoinHostPort(h, port)
}

// isIDSegment reports whether a path segment looks like
// an object id: all digits, a UUID, or a long token
// (at least 16 characters of [A-Za-z0-9_-] mixing
// letters and digits — ULIDs, nanoids, ObjectIds and
// similar; the digit requirement keeps long resource
// names like "authentication-settings" out). A trailing
// .json/.xml/.html extension is ignored for the test.
func isIDSegment(seg string) bool {
	core := seg
	for _, ext := range []string{".json", ".xml", ".html"} {
		if strings.HasSuffix(strings.ToLower(core), ext) {
			core = core[:len(core)-len(ext)]
			break
		}
	}
	if core == "" {
		return false
	}
	if isAllDigits(core) || isUUID(core) {
		return true
	}
	if len(core) < 16 {
		return false
	}
	hasLetter, hasDigit := false, false
	for _, r := range core {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			hasLetter = true
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return hasLetter && hasDigit
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// isUUID reports whether s has the canonical
// 8-4-4-4-12 hexadecimal UUID shape (either case).
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
	}
	return true
}

// slugify lower-cases a path segment and folds every
// run of non-alphanumeric characters into one '-',
// trimming leading and trailing dashes.
func slugify(seg string) string {
	var b strings.Builder
	lastDash := true // suppress a leading dash
	for _, r := range strings.ToLower(seg) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

// uniqueName returns name, or name-2, name-3, … when
// name is already taken, recording the result in used.
func uniqueName(name string, used map[string]bool) string {
	if !used[name] {
		used[name] = true
		return name
	}
	for n := 2; ; n++ {
		candidate := name + "-" + strconv.Itoa(n)
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
	}
}
