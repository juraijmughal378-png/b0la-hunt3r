// Package replayplan drafts an authz-matrix plan from
// recorded owner exchanges, entirely offline. It turns
// every object-like URL the owner was seen touching
// (a path carrying an id segment) into the standard
// check set for that object: one read check plus PUT,
// PATCH and DELETE write checks against the same URL,
// each write carrying a PUT restore that re-plants the
// canary marker.
//
// The output is a draft, not a runnable plan: write
// bodies are placeholders the operator must adapt to
// the target's real fields, and marker_file is left
// empty for the operator to fill in. Draft itself
// never touches the network or the filesystem.
package replayplan

import (
	"net/url"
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
}

// Draft builds draft checks from the owner's recorded
// exchanges. Only exchanges whose IdentityLabel equals
// ownerLabel are considered (an empty ownerLabel drafts
// nothing). An exchange contributes when its URL path
// contains an id segment — numeric, UUID, or a long
// token — and is not a login/auth path.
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
	seen := map[string]bool{} // method + " " + URL template
	usedNames := map[string]bool{}
	for _, ex := range exchanges {
		if ex.IdentityLabel != ownerLabel {
			continue
		}
		template, resource, ok := objectTemplate(ex.URL)
		if !ok {
			continue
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
			ReadURL: ex.URL,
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
				ReadURL:       ex.URL,
				WriteMethod:   method,
				WriteURL:      ex.URL,
				WriteBody:     body,
				RestoreMethod: "PUT",
				RestoreURL:    ex.URL,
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
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	lastID := -1
	for i, seg := range segments {
		if isAuthSegment(seg) {
			return "", "", false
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
	if u.Scheme != "" {
		b.WriteString(strings.ToLower(u.Scheme))
		b.WriteString("://")
	}
	b.WriteString(strings.ToLower(u.Host))
	b.WriteString("/")
	b.WriteString(strings.Join(parts, "/"))
	if u.RawQuery != "" {
		b.WriteString("?")
		b.WriteString(u.RawQuery)
	}
	return b.String(), resource, true
}

// isAuthSegment reports whether a path segment names a
// login/auth endpoint, matching whole words split on
// '-' and '_' so "auth-callback" and "reset_password"
// count but "author" and "tokens" do not. A segment
// that is itself an id is never an auth segment.
func isAuthSegment(seg string) bool {
	if isIDSegment(seg) {
		return false
	}
	for _, word := range strings.FieldsFunc(strings.ToLower(seg), func(r rune) bool {
		return r == '-' || r == '_'
	}) {
		if authSegments[word] {
			return true
		}
	}
	return false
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
