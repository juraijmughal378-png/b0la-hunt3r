package replayplan

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// Custom-action + QUERY + nested-swap drafting
// (2026-12-21, WSTG APIT-02 research).
//
// Before this, a recorded GET /notes/42/export drafted
// GET+PUT+PATCH+DELETE against the /export URL itself
// (restore = PUT to /export), and a recorded
// GET /notes/42/delete drafted DELETE/PUT/PATCH on
// /delete. Trailing segments after the last id are now
// classified:
//
//   - read-like actions (export/download/preview/print):
//     one read check on the action URL, plus the normal
//     object set from the stripped object URL;
//   - state-like actions (share/archive/publish/
//     duplicate/clone/star/pin): one POST write check to
//     the action URL with read/restore on the stripped
//     object URL, plus the object set;
//   - anything else (delete/remove/destroy/comments/…):
//     object set only, never a write against the
//     trailing URL.
//
// Auth segments anywhere in the full URL still refuse
// the whole exchange first. A share/export that does
// not change the owner read will honestly judge
// NOT_CONFIRMED in write/read kind; function kind with
// verify_url is the proof shape for those (docs).
var readLikeActions = map[string]bool{
	"export": true, "download": true,
	"preview": true, "print": true,
}

var stateLikeActions = map[string]bool{
	"share": true, "archive": true, "publish": true,
	"duplicate": true, "clone": true, "star": true,
	"pin": true,
	// Wave 7A: approve/reject are the same custom-
	// action shape (planlint/readbody already treat
	// approve as destructive).
	"approve": true, "reject": true,
}

// normalizeActionWord judges a trailing segment as an
// action word: matrix parameters ("export;format=pdf")
// and a format extension ("export.json") are routing
// decoration a server strips before dispatch, so the
// classification strips them too (wave 7A). The
// original segment is still what gets drafted.
func normalizeActionWord(seg string) string {
	name, _, _ := strings.Cut(seg, ";")
	name = strings.TrimSpace(name)
	for _, ext := range []string{".json", ".xml", ".html"} {
		if strings.HasSuffix(strings.ToLower(name), ext) {
			name = name[:len(name)-len(ext)]
			break
		}
	}
	return strings.ToLower(strings.TrimSpace(name))
}

// splitTrailingAction returns the trailing action word
// after the last id segment ("" when the URL ends at
// the id), the original trailing segment as recorded
// (extension/matrix spelling preserved for drafting),
// and the stripped object URL ending at that id. ok is
// false when there is no id segment or any segment is
// an auth segment.
func splitTrailingAction(cleaned string) (action, actionSegment, objectURL string, ok bool) {
	u, err := url.Parse(cleaned)
	if err != nil {
		return "", "", "", false
	}
	// An encoded separator (%2F, %5C, at any encoding
	// level) is one segment, not routing structure:
	// splitting the decoded path invented an export
	// action from /notes/42%2Fexport and drafted the
	// parent as the object for
	// /users/7/notes/42%2Fexport. Fail closed on the
	// whole exchange (wave 18B).
	for _, seg := range strings.Split(u.EscapedPath(), "/") {
		if decoded, ok := repeatedlyUnescape(seg, false); ok &&
			strings.ContainsAny(decoded, "/\\") {
			return "", "", "", false
		}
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
			return "", "", "", false
		}
		if isIDSegment(seg) {
			lastID = i
		}
	}
	if lastID < 0 {
		return "", "", "", false
	}
	stripped := *u
	stripped.Path = "/" + strings.Join(segments[:lastID+1], "/")
	stripped.RawQuery = ""
	stripped.Fragment = ""
	if lastID == len(segments)-1 {
		return "", "", cleaned, true
	}
	trailing := segments[lastID+1:]
	// Only a single trailing segment can be an action;
	// deeper tails are sub-resources, never drafted
	// against.
	if len(trailing) == 1 {
		return normalizeActionWord(trailing[0]), trailing[0], stripped.String(), true
	}
	return "subresource", "", stripped.String(), true
}

// sanitizedQueryBody strips sensitive keys from a
// recorded QUERY JSON body and re-marshals it, or
// returns "" when the body is not safe JSON filter
// shape. The marker placeholder never rides a read leg.
func sanitizedQueryBody(body string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return ""
	}
	// Decode FIRST, then scan keys and string values:
	// a raw-text pre-scan misses escape spellings
	// ({"note":"b0la\u002dcanary-..."} decodes to the
	// literal marker). UseNumber preserves big-int IDs
	// exactly instead of float64 rounding them onto a
	// different object (reviewer 2026-12-21).
	// The recorded body itself must pass the safe-read
	// gate before sanitising: re-marshalling erases
	// duplicate keys ({"filter":1,"filter":2} would
	// draft as the last value only, a parser
	// differential the gate refuses) — wave 7A.
	if !stateverify.IsSafeReadBody("QUERY", body) {
		return ""
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return ""
	}
	// Exactly one JSON value: trailing data
	// ({"filter":1} {"action":"delete"}) is not a
	// filter shape to draft from, even though only
	// the first value would be re-marshalled.
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return ""
	}
	if !scanSafeValues(v) || queryBodyDestructiveAction(v) {
		return ""
	}
	cleaned := stripSensitiveKeys(v)
	raw, err := json.Marshal(cleaned)
	if err != nil {
		return ""
	}
	if strings.Contains(strings.ToLower(string(raw)), "b0la-canary-") ||
		strings.Contains(strings.ToLower(string(raw)), "{{marker}}") {
		return ""
	}
	if !stateverify.IsSafeReadBody("QUERY", string(raw)) {
		return ""
	}
	return string(raw)
}

// credentialShaped reports whether s carries a
// Bearer/Basic credential with any separator a header
// parser might honour ("Bearer\tx", "bearer:x"), not
// only the single-space spelling. A bare scheme name
// ("basic", "basic-auth") is a filter value, not a
// credential, and passes. Lane N: a JWT (three
// base64url segments, header starting eyJ) or a known
// secret-token prefix (sk-, ghp_, AKIA…, xoxb-…) in an
// innocuous-named parameter (?state=eyJ…) is credential
// material too and must not ride a drafted plan.
func credentialShaped(s string) bool {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "eyJ") {
		parts := strings.Split(trimmed, ".")
		if len(parts) == 3 {
			jwt := true
			for _, part := range parts {
				if len(part) < 4 {
					jwt = false
					break
				}
				for _, r := range part {
					if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
						r >= '0' && r <= '9' || r == '-' || r == '_') {
						jwt = false
						break
					}
				}
			}
			if jwt {
				return true
			}
		}
	}
	for _, prefix := range []string{
		"sk-", "ghp_", "gho_", "github_pat_", "xoxb-",
		"xoxp-", "AKIA", "-----BEGIN",
	} {
		if strings.HasPrefix(trimmed, prefix) && len(trimmed) > len(prefix)+8 {
			return true
		}
	}
	lower := strings.ToLower(s)
	for _, scheme := range []string{"bearer", "basic"} {
		for from := 0; ; {
			i := strings.Index(lower[from:], scheme)
			if i < 0 {
				break
			}
			i += from
			from = i + len(scheme)
			if i > 0 && lower[i-1] >= 'a' && lower[i-1] <= 'z' {
				continue
			}
			rest := lower[i+len(scheme):]
			if rest == "" {
				continue
			}
			switch rest[0] {
			case ' ', '\t', ':', '=', '/':
				if strings.Trim(rest, " \t:=/") != "" {
					return true
				}
			}
		}
	}
	return false
}

// markerShaped reports whether s carries the canary or
// the {{marker}} placeholder in any inner spacing.
func markerShaped(s string) bool {
	lower := strings.ToLower(s)
	if strings.Contains(lower, "b0la-canary-") {
		return true
	}
	compact := strings.NewReplacer(" ", "", "\t", "").Replace(lower)
	return strings.Contains(compact, "{{marker}}")
}

// scanSafeValues refuses credential/marker-shaped
// strings anywhere in the decoded body, keys included:
// {"{{marker}}":1} would otherwise draft the
// placeholder as a filter key (wave 7A).
func scanSafeValues(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if markerShaped(k) || credentialShaped(k) ||
				!scanSafeValues(val) {
				return false
			}
		}
	case []any:
		for _, val := range t {
			if !scanSafeValues(val) {
				return false
			}
		}
	case string:
		if markerShaped(t) || credentialShaped(t) {
			return false
		}
	}
	return true
}

// queryBodyDestructiveAction closes the QUERY filter
// shapes the shared readbody gate word-splits too
// narrowly (wave 7A, mirrors planlint): an
// action-shaped key whose value is an array/object
// carrying the destructive name, or a string spelling
// it with '/'/':' separators. GraphQL envelopes are
// exempt: variables are query arguments.
func queryBodyDestructiveAction(v any) bool {
	if top, ok := v.(map[string]any); ok {
		for key := range top {
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "query", "mutation", "operationname", "variables":
				return false
			}
		}
	}
	destructive := map[string]bool{
		"delete": true, "remove": true, "destroy": true,
		"wipe": true, "purge": true, "transfer": true,
		"grant": true, "revoke": true, "reset": true,
		"share": true, "archive": true, "publish": true,
		"duplicate": true, "clone": true, "star": true,
		"pin": true, "approve": true, "reject": true,
		"restore": true, "undelete": true,
		"update": true, "create": true, "put": true,
		"patch": true, "post": true, "mutation": true,
	}
	var valueWalk func(any) bool
	valueWalk = func(v any) bool {
		switch t := v.(type) {
		case map[string]any:
			for _, val := range t {
				if valueWalk(val) {
					return true
				}
			}
		case []any:
			for _, val := range t {
				if valueWalk(val) {
					return true
				}
			}
		case string:
			for _, w := range segmentWords(t) {
				if destructive[w] {
					return true
				}
			}
		}
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch t := v.(type) {
		case map[string]any:
			for k, val := range t {
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "action", "operation", "op", "cmd",
					"command", "verb", "type", "kind",
					"intent":
					if valueWalk(val) {
						return true
					}
				}
				if walk(val) {
					return true
				}
			}
		case []any:
			for _, val := range t {
				if walk(val) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}

func stripSensitiveKeys(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range t {
			if sensitiveParam(k) {
				continue
			}
			out[k] = stripSensitiveKeys(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = stripSensitiveKeys(val)
		}
		return out
	default:
		return v
	}
}

// DraftWithPeer is Draft plus nested parent/child swap
// read checks. For a template with at least two id
// segments seen for both owner and peer (e.g. owner
// /users/7/notes/42, peer /users/9/notes/43) it emits:
//
//   - parent-swap: peer's first id + owner's last id
//     (/users/9/notes/42) — is the child bound to the
//     parent, or only the child id checked?
//   - child-swap: owner's first id + peer's last id
//     (/users/7/notes/43) — the mirror question.
//
// Swap checks are read kind only; swap writes stay
// hand-written so the operator supplies the restore.
// Without peer exchanges on the same template nothing
// extra is emitted — no placeholder URLs are invented.
func DraftWithPeer(exchanges []models.Exchange, ownerLabel, peerLabel string) []DraftCheck {
	checks := Draft(exchanges, ownerLabel)
	if ownerLabel == "" || peerLabel == "" || ownerLabel == peerLabel {
		return checks
	}
	usedNames := map[string]bool{}
	for _, c := range checks {
		usedNames[c.Name] = true
	}
	type concrete struct {
		url      string
		segments []string
		idIdx    []int
		resource string
	}
	// Swap URLs strip the ordinary query string, so
	// peer matching ignores it too (wave 18B): owner
	// ?view=full pairs with peer ?view=summary.
	peerKey := func(template string) string {
		key, _, _ := strings.Cut(template, "?")
		return key
	}
	firstByTemplate := func(label string) map[string]concrete {
		out := map[string]concrete{}
		for _, ex := range exchanges {
			if ex.IdentityLabel != label {
				continue
			}
			if _, intent := classifyGraphQL(ex); intent {
				continue
			}
			cleaned := cleanDraftURL(ex.URL)
			_, _, objectURL, ok := splitTrailingAction(cleaned)
			if !ok {
				continue
			}
			template, resource, ok := objectTemplate(objectURL)
			if !ok {
				continue
			}
			if _, dup := out[peerKey(template)]; dup {
				continue
			}
			u, err := url.Parse(objectURL)
			if err != nil {
				continue
			}
			var segments []string
			var idIdx []int
			for _, seg := range strings.Split(u.Path, "/") {
				if seg == "" {
					continue
				}
				if isIDSegment(seg) {
					idIdx = append(idIdx, len(segments))
				}
				segments = append(segments, seg)
			}
			if len(idIdx) < 2 {
				continue
			}
			out[peerKey(template)] = concrete{url: objectURL, segments: segments, idIdx: idIdx, resource: resource}
		}
		return out
	}
	ownerByTemplate := firstByTemplate(ownerLabel)
	peerByTemplate := firstByTemplate(peerLabel)
	// Deterministic order: owner first-seen template
	// order is recovered from the drafted checks' read
	// URLs is fragile; instead iterate exchanges again.
	seenTemplate := map[string]bool{}
	for _, ex := range exchanges {
		if ex.IdentityLabel != ownerLabel {
			continue
		}
		if _, intent := classifyGraphQL(ex); intent {
			continue
		}
		cleaned := cleanDraftURL(ex.URL)
		_, _, objectURL, ok := splitTrailingAction(cleaned)
		if !ok {
			continue
		}
		template, _, ok := objectTemplate(objectURL)
		if !ok || seenTemplate[template] {
			continue
		}
		seenTemplate[template] = true
		own, hasOwn := ownerByTemplate[peerKey(template)]
		peer, hasPeer := peerByTemplate[peerKey(template)]
		if !hasOwn || !hasPeer {
			continue
		}
		swap := func(idPos int, from concrete) string {
			segs := append([]string(nil), own.segments...)
			segs[own.idIdx[idPos]] = from.segments[from.idIdx[idPos]]
			u, _ := url.Parse(own.url)
			u.Path = "/" + strings.Join(segs, "/")
			u.RawQuery = ""
			return u.String()
		}
		first, last := 0, len(own.idIdx)-1
		// Identical ids draft no swap: the URL would be
		// byte-identical to the plain read check and
		// triple-count one proof.
		if own.segments[own.idIdx[first]] != peer.segments[peer.idIdx[first]] {
			checks = append(checks, DraftCheck{
				Name:    uniqueName("read-"+own.resource+"-parent-swap-{id}", usedNames),
				Kind:    "read",
				ReadURL: swap(first, peer),
			})
		}
		if own.segments[own.idIdx[last]] != peer.segments[peer.idIdx[last]] {
			checks = append(checks, DraftCheck{
				Name:    uniqueName("read-"+own.resource+"-child-swap-{id}", usedNames),
				Kind:    "read",
				ReadURL: swap(last, peer),
			})
		}
	}
	return checks
}
