// Package actionlevel is the action-level BOLA inventory over
// recorded traffic: the build of 2026-12-08, from that day's
// research note (hidden_files/research/research-2026-12-08.md
// §1–2).
//
// Kaur (2026) classified 107 HackerOne IDOR / improper-access-
// control disclosures and found Action-Level Object BOLA —
// unauthorised state-changing actions on another user's
// object — is 41.7% of confirmed cases: the severe half of
// the problem is writes, not reads. The vibe-eval CRUD study
// adds the verb weighting: PUT is the most frequent BOLA verb
// (it replaces the whole row and ownership is rarely
// re-checked), then PATCH, with DELETE moderate and POST low.
// A route can be safe on GET and broken on PUT, so verb
// coverage has to be inventoried per object family, not
// assumed from the read path.
//
// For each object family in the recordings (the path template
// up to the last ID-shaped segment, e.g. /api/documents/{id}),
// the module records which state-changing verbs were ever
// exercised on its objects (PUT/PATCH/DELETE, plus POST
// sub-actions such as /documents/{id}/share), by which
// identities, and with what outcomes. A write is
// cross-identity when another identity also touched the same
// object in the recordings — the offline-measurable shadow of
// "someone else's object". The module also records whether a
// successful cross-identity write was ever re-read afterwards
// by a different identity (Excession Labs' rule: verify
// changes from the owner's account; a status code alone does
// not prove a check passed).
//
// Object IDs are anchored in the URL path only — the firm
// attribution, as in secondpath. Body/query IDs are not
// followed here: a write names its object in the path, and
// guessing ownership from a bare body "id" would invent
// cross-identity writes that never happened. The same object
// reached through a different route prefix is a different
// family here; that axis belongs to secondpath. Collection
// creates (POST /api/documents with no object ID) are not
// action-level writes and are not counted.
//
// Verdicts per family:
//   - write_cross_identity_succeeded: at least one
//     cross-identity write returned 2xx — the loudest signal
//     this module can raise from recordings alone.
//   - write_cross_identity_refused: cross-identity writes
//     were attempted and every one was refused (401/403/404)
//     — evidence a check exists on the write path.
//   - write_cross_identity_inconclusive: cross-identity
//     writes were attempted, none succeeded, but not every
//     one was refused either (a 400/409/5xx says nothing
//     about the authorisation check).
//   - write_own_identity_only: writes were observed, but
//     never on an object another identity also touched — the
//     write path is untested cross-identity.
//   - write_unexercised: reads were observed and no
//     state-changing verb ever was — the severe half of the
//     family is completely uninventoried.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk rule. The
// module cannot prove the object belonged to the other
// identity: it may be shared, public, or transferred, and a
// 2xx write may have changed nothing. Confirmation needs
// canary objects, cross-identity replay (Week 3 traffic,
// stopped by the user) and the Week 4 oracle verifying the
// change from the owner's account.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Values are never
// recorded — only templates, verbs, identities and counts.
package actionlevel

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictCrossWriteSucceeded    = "write_cross_identity_succeeded"
	VerdictCrossWriteInconclusive = "write_cross_identity_inconclusive"
	VerdictCrossWriteRefused      = "write_cross_identity_refused"
	VerdictOwnOnly                = "write_own_identity_only"
	VerdictUnexercised            = "write_unexercised"
)

// verbPriority orders the state-changing verbs by observed
// BOLA frequency (research-2026-12-08 §2): PUT first, then
// PATCH, DELETE, and POST sub-actions last.
var verbPriority = []string{"PUT", "PATCH", "DELETE", "POST"}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment) ||
		models.IsOpaqueIDSegment(segment)
}

func isWriteVerb(method string) bool {
	switch method {
	case "PUT", "PATCH", "DELETE", "POST":
		return true
	}
	return false
}

func isReadVerb(method string) bool {
	return method == "GET" || method == "HEAD"
}

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// normalizeLabel folds an identity label to its first
// field, dropping zero-width/format characters and
// blanking controls: padded spellings of one identity
// aggregate instead of fabricating a cross-identity
// write, and no label can inject Detail lines.
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		if r >= 0x200b && r <= 0x200f || r == 0xfeff || r >= 0x202a && r <= 0x202e {
			return -1
		}
		return r
	}, label)
	if fields := strings.Fields(label); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

// pathSegments returns the URL path segments of an
// exchange, judged as a browser/server pair would:
// tab/newline stripped, backslashes read as slashes for
// http(s), matrix parameters dropped (a ;jsessionid=
// value is never route structure and never recorded),
// control characters stripped, and dot segments
// resolved so spelling variants of one family group.
func pathSegments(rawURL string) []string {
	rawURL = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(rawURL)
	lower := strings.ToLower(rawURL)
	if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
		rawURL = strings.ReplaceAll(rawURL, "\\", "/")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		switch seg {
		case "":
		case ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, seg)
		}
	}
	return out
}

// familyOf derives the object family from a URL path: the
// template up to and including the last ID-shaped segment
// (/api/documents/9/share → /api/documents/{id}), the
// collection segment before that ID, and the object ID
// itself. ok is false when the path names no object.
func familyOf(rawURL string) (template, collection, objectID string, ok bool) {
	segments := pathSegments(rawURL)
	last := -1
	for i, seg := range segments {
		if isIDShaped(seg) {
			last = i
		}
	}
	if last < 0 {
		return "", "", "", false
	}
	parts := make([]string, 0, last+1)
	for i := 0; i <= last; i++ {
		if models.IsTokenPathSegment(segments[i]) {
			parts = append(parts, "{redacted}")
		} else if isIDShaped(segments[i]) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(segments[i]))
		}
	}
	collection = "/"
	if last > 0 {
		// Never record a value as the collection.
		collection = models.FoldPathSegment(segments[last-1])
		if isIDShaped(segments[last-1]) {
			collection = "{id}"
		}
	}
	objectID = segments[last]
	switch {
	case uuidRe.MatchString(objectID), objectIDRe.MatchString(objectID):
		// Hex IDs are case-insensitive spellings of one
		// object.
		objectID = strings.ToLower(objectID)
	case numericRe.MatchString(objectID):
		// 042 and 42 name the same numeric object.
		objectID = strings.TrimLeft(objectID, "0")
		if objectID == "" {
			objectID = "0"
		}
	}
	return "/" + strings.Join(parts, "/"), collection, objectID, true
}

// VerbStat is one state-changing verb's record within a
// family: attempts, outcomes, and the cross-identity split.
type VerbStat struct {
	Verb           string
	Attempts       int
	Successes      int
	Refusals       int
	CrossAttempts  int
	CrossSuccesses int
	CrossRefusals  int
	Identities     []string
}

// Family is one object family's action-level record: verb
// coverage, cross-identity write evidence, and the verdict.
type Family struct {
	Template              string
	Collection            string
	Objects               int
	Identities            []string
	Reads                 int
	Writes                int
	CrossWrites           int
	CrossWriteSuccesses   int
	CrossWriteRefusals    int
	RereadAfterCrossWrite bool
	Verbs                 []VerbStat
	Verdict               string
}

// Detail explains the family in one sentence.
func (f Family) Detail() string {
	verbs := []string{}
	for _, v := range f.Verbs {
		verbs = append(verbs, v.Verb)
	}
	coverage := "no state-changing verb was ever exercised"
	if len(verbs) > 0 {
		coverage = "state-changing verbs exercised: " + strings.Join(verbs, ", ")
	}
	switch f.Verdict {
	case VerdictCrossWriteSucceeded:
		reread := "and no later re-read by another identity verified the change"
		if f.RereadAfterCrossWrite {
			reread = "and a later re-read by another identity followed it"
		}
		return fmt.Sprintf("%s: %d cross-identity write(s) returned 2xx on objects another identity also touched (%s); %s — ownership is not proven by recordings, the oracle must confirm the change from the owner's account", f.Template, f.CrossWriteSuccesses, coverage, reread)
	case VerdictCrossWriteRefused:
		return fmt.Sprintf("%s: %d cross-identity write(s) attempted, every one refused (401/403/404) — evidence a check exists on the write path (%s)", f.Template, f.CrossWrites, coverage)
	case VerdictCrossWriteInconclusive:
		return fmt.Sprintf("%s: %d cross-identity write(s) attempted, none succeeded but not every one was refused — the non-refusal outcomes say nothing about the authorisation check (%s)", f.Template, f.CrossWrites, coverage)
	case VerdictOwnOnly:
		return fmt.Sprintf("%s: %d write(s) observed, never on an object another identity also touched — the write path is untested cross-identity (%s)", f.Template, f.Writes, coverage)
	default:
		return fmt.Sprintf("%s: %d read(s) observed and %s — the severe half of this family is uninventoried", f.Template, f.Reads, coverage)
	}
}

// touch is one recorded exchange reduced to what the
// inventory needs, kept in recording order for the re-read
// check.
type touch struct {
	family   string
	object   string
	identity string
	method   string
	status   int
}

// Analyze inventories the action-level record of every object
// family in the recordings, in verdict-severity order, then
// template order.
func Analyze(exchanges []models.Exchange) []Family {
	// First pass: reduce exchanges to anchored touches and
	// learn which identities touched each object.
	touches := []touch{}
	collections := map[string]string{}
	objectIdentities := map[string]map[string]bool{}
	for _, ex := range exchanges {
		method := normalizeMethod(ex.Method)
		if !isReadVerb(method) && !isWriteVerb(method) {
			continue
		}
		template, collection, objectID, ok := familyOf(ex.URL)
		if !ok {
			continue
		}
		key := template + "\x00" + objectID
		identity := normalizeLabel(ex.IdentityLabel)
		touches = append(touches, touch{
			family:   template,
			object:   key,
			identity: identity,
			method:   method,
			status:   ex.Status,
		})
		collections[template] = collection
		if identity != "" {
			if objectIdentities[key] == nil {
				objectIdentities[key] = map[string]bool{}
			}
			objectIdentities[key][identity] = true
		}
	}

	// Second pass: aggregate per family. A write is
	// cross-identity when some other identity also touched
	// the same object anywhere in the recordings.
	type verbAgg struct {
		stat       VerbStat
		identities map[string]bool
	}
	type familyAgg struct {
		family     Family
		objects    map[string]bool
		identities map[string]bool
		verbs      map[string]*verbAgg
	}
	families := map[string]*familyAgg{}
	order := []string{}
	get := func(template string) *familyAgg {
		fa, ok := families[template]
		if !ok {
			fa = &familyAgg{
				family:     Family{Template: template, Collection: collections[template]},
				objects:    map[string]bool{},
				identities: map[string]bool{},
				verbs:      map[string]*verbAgg{},
			}
			families[template] = fa
			order = append(order, template)
		}
		return fa
	}
	// Successful cross-identity writers per object, in
	// recording order, for the re-read check: a read by a
	// different labelled identity after such a write.
	crossWriters := map[string]map[string]bool{}
	for _, t := range touches {
		fa := get(t.family)
		fa.objects[t.object] = true
		if t.identity != "" {
			fa.identities[t.identity] = true
		}
		if isReadVerb(t.method) {
			fa.family.Reads++
			if t.identity != "" {
				for writer := range crossWriters[t.object] {
					if writer != t.identity {
						fa.family.RereadAfterCrossWrite = true
						break
					}
				}
			}
			continue
		}
		fa.family.Writes++
		va, ok := fa.verbs[t.method]
		if !ok {
			va = &verbAgg{stat: VerbStat{Verb: t.method}, identities: map[string]bool{}}
			fa.verbs[t.method] = va
		}
		va.stat.Attempts++
		if t.identity != "" {
			va.identities[t.identity] = true
		}
		if isSuccess(t.status) {
			va.stat.Successes++
		}
		if isRefusal(t.status) {
			va.stat.Refusals++
		}
		// An unlabelled write cannot be attributed
		// cross-identity: it may be the owner's own.
		cross := false
		if t.identity != "" {
			for other := range objectIdentities[t.object] {
				if other != t.identity {
					cross = true
					break
				}
			}
		}
		if !cross {
			continue
		}
		fa.family.CrossWrites++
		va.stat.CrossAttempts++
		if isSuccess(t.status) {
			fa.family.CrossWriteSuccesses++
			va.stat.CrossSuccesses++
			if crossWriters[t.object] == nil {
				crossWriters[t.object] = map[string]bool{}
			}
			crossWriters[t.object][t.identity] = true
		}
		if isRefusal(t.status) {
			fa.family.CrossWriteRefusals++
			va.stat.CrossRefusals++
		}
	}
	out := []Family{}
	for _, template := range order {
		fa := families[template]
		f := fa.family
		f.Objects = len(fa.objects)
		f.Identities = sortedKeys(fa.identities)
		for _, verb := range verbPriority {
			if va, ok := fa.verbs[verb]; ok {
				va.stat.Identities = sortedKeys(va.identities)
				f.Verbs = append(f.Verbs, va.stat)
			}
		}
		switch {
		case f.CrossWriteSuccesses > 0:
			f.Verdict = VerdictCrossWriteSucceeded
		case f.CrossWrites > 0 && f.CrossWriteRefusals == f.CrossWrites:
			f.Verdict = VerdictCrossWriteRefused
		case f.CrossWrites > 0:
			f.Verdict = VerdictCrossWriteInconclusive
		case f.Writes > 0:
			f.Verdict = VerdictOwnOnly
		default:
			f.Verdict = VerdictUnexercised
		}
		out = append(out, f)
	}
	severity := map[string]int{
		VerdictCrossWriteSucceeded:    0,
		VerdictCrossWriteInconclusive: 1,
		VerdictCrossWriteRefused:      2,
		VerdictOwnOnly:                3,
		VerdictUnexercised:            4,
	}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		return out[i].Template < out[j].Template
	})
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
