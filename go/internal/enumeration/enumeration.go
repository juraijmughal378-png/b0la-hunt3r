// Package enumeration is the ID-enumeration pattern
// inventory over recorded traffic: the third extra-session
// build of 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208-c.md
// §2).
//
// Enumeration is BOLA's scale sibling: one guessable ID is
// a targeted breach, but sequential IDs with no rate limit
// turn the same weakness into a full walk of the database.
// The detection pattern in logs is sequential iteration
// through object IDs — monotonically increasing identifiers,
// many distinct objects per session, clusters of
// authorisation failures. Detection never replaces
// server-side authorisation checks; it tells you where the
// walk happened and which family to check first.
//
// This module inventories, per identity and object family
// (the path template up to its last numeric ID segment),
// the distinct numeric IDs touched in recording order: how
// many, the longest consecutive run among them, how many
// steps moved monotonically upward by one, and the
// success/refusal split. Only families where one identity
// touched at least five distinct IDs are reported — below
// that, ordinary use and probing are indistinguishable.
//
// Verdicts per (identity, family):
//   - enumeration_walk: at least five distinct IDs and a
//     walk shape — a consecutive run of four or more, or
//     four or more +1 steps in recording order.
//   - enumeration_spread: at least five distinct IDs with
//     no walk shape — wide access, not sequential.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow/versiondrift/adminpath/fieldvis/
// tenantid/redirect rule. A crawler, an admin export or a
// legitimate list-then-detail client walks IDs exactly like
// an enumerator; recordings cannot tell intent, and the
// IDs may all belong to the caller. The ownership map and
// the Week 4 oracle decide whose objects they were. ID
// values are counted and ranged, never listed.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package enumeration

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^[+-]?\d+$`)
	// Extension-suffixed ID: the suffix must start with a
	// letter, so a decimal value (1.5) is not ID 1.
	extensionIDRe = regexp.MustCompile(`^([+-]?\d+)\.([A-Za-z][A-Za-z0-9]*)$`)
	// Prefixed numeric ID (user-1, doc_1); the prefix is
	// family-defining and stays in the template.
	prefixedIDRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9]*[-_])([+-]?\d+)$`)
	// Slug numeric ID (123-hello-world); a digit-led
	// suffix is a date or range, never a slug.
	slugIDRe = regexp.MustCompile(`^([+-]?\d+)-([A-Za-z].*)$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictWalk   = "enumeration_walk"
	VerdictSpread = "enumeration_spread"
)

// Thresholds: distinct IDs before a family is reported, and
// the run/step length that makes it a walk.
const (
	MinDistinct = 5
	WalkRun     = 4
)

// familyOf derives the object family (template up to the
// last numeric ID segment, earlier ID-shaped segments
// collapsed) and that ID's value. ok is false when the path
// carries no numeric ID.
func familyOf(rawURL string) (family string, id int64, ok bool) {
	parsed, err := parsePage(rawURL)
	if err != nil {
		return "", 0, false
	}
	// Browsers treat backslash as a path separator on
	// http(s) URLs, including the percent-encoded form
	// (already decoded into Path by url.Parse).
	segments := []string{}
	for _, seg := range strings.Split(strings.ReplaceAll(parsed.Path, "\\", "/"), "/") {
		seg = cleanSegment(seg)
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		segments = append(segments, seg)
	}
	lastNumeric := -1
	var value int64
	lastTemplate := "{id}"
	for i, seg := range segments {
		if v, template, ok := segmentID(seg); ok {
			lastNumeric, value, lastTemplate = i, v, template
		}
	}
	// Query-carried ID walk (?id=1..6). A query ID wins
	// when the path carries no numeric ID, or only a
	// non-final one (a tenant/version/date number must
	// not mask the varying object ID); a final path ID
	// is the object and wins over the query.
	if qname, qv, ok := queryID(parsed); ok &&
		(lastNumeric < 0 || lastNumeric != len(segments)-1) {
		parts := []string{}
		for _, seg := range segments {
			parts = append(parts, foldSegment(seg))
		}
		// The parameter name is the ID's type: ?user_id=
		// and ?order_id= on one path are different object
		// families and must never pool into one walk
		// (review 2026-12-26).
		return "/" + strings.Join(parts, "/") + "?" +
			renderQueryParam(qname) + "={id}", qv, true
	}
	if lastNumeric < 0 {
		return "", 0, false
	}
	parts := []string{}
	for _, seg := range segments[:lastNumeric] {
		parts = append(parts, foldSegment(seg))
	}
	return "/" + strings.Join(parts, "/") + "/" + lastTemplate, value, true
}

// segmentID extracts a numeric object ID from one path
// segment and the template that segment renders as.
// Plain, extension-suffixed (1.json), prefixed (user-1)
// and slug (123-hello) shapes count; decimals (1.5),
// dates (2026-12-19) and pagination prefixes (page-1)
// do not.
func segmentID(seg string) (int64, string, bool) {
	parse := func(raw string) (int64, bool) {
		if !numericRe.MatchString(raw) {
			return 0, false
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		return v, err == nil
	}
	if v, ok := parse(seg); ok {
		return v, "{id}", true
	}
	if m := extensionIDRe.FindStringSubmatch(seg); m != nil {
		if v, ok := parse(m[1]); ok {
			return v, "{id}", true
		}
	}
	if m := prefixedIDRe.FindStringSubmatch(seg); m != nil {
		prefix := strings.TrimRight(m[1], "-_")
		if prefix == "page" || prefix == "pages" || prefix == "pagination" {
			return 0, "", false
		}
		if v, ok := parse(m[2]); ok {
			return v, m[1] + "{id}", true
		}
	}
	if m := slugIDRe.FindStringSubmatch(seg); m != nil {
		if v, ok := parse(m[1]); ok {
			return v, "{id}", true
		}
	}
	return 0, "", false
}

// queryID returns the numeric ID carried by an ID-shaped
// query parameter: exact id / object_id first, then any
// *_id / *-id / *Id / *ID name in sorted order, with
// principal/context names (user_id, owner_id, tenant_id…)
// last — a constant caller or tenant ID must not mask the
// varying object ID beside it (the grants principal rule).
// A lone principal ID still counts: walking user IDs is
// enumeration too. Lookalikes (valid, grid) never count.
// renderQueryParam renders a query parameter name for the
// family string. Ordinary ID names print (they are the type);
// a secret-shaped or otherwise unsafe name folds to a short
// hash so distinct names still never pool and the name itself
// never prints.
func renderQueryParam(name string) string {
	safe := len(name) <= 64 && !containsSecretShape(name)
	if safe {
		for i := 0; i < len(name); i++ {
			c := name[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '_' || c == '-') {
				safe = false
				break
			}
		}
	}
	if safe && name != "" {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return "{redacted}-" + hex.EncodeToString(sum[:4])
}

// foldDigits folds Arabic-Indic and Extended Arabic-Indic
// digits to ASCII (idanalysis parity); fullwidth digits fold
// through foldLookalike.
func foldDigits(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case '٠' <= r && r <= '٩':
			return '0' + (r - '٠')
		case '۰' <= r && r <= '۹':
			return '0' + (r - '۰')
		}
		return r
	}, s)
}

func queryID(parsed *url.URL) (string, int64, bool) {
	query := parsed.Query()
	contextNames := map[string]bool{
		"user_id": true, "userid": true, "owner_id": true,
		"ownerid": true, "actor_id": true, "actorid": true,
		"sender_id": true, "senderid": true,
		"author_id": true, "authorid": true,
		"recipient_id": true, "recipientid": true,
		"follower_id": true, "followerid": true,
		"subscriber_id": true, "subscriberid": true,
		"tenant_id": true, "tenantid": true,
		"org_id": true, "orgid": true,
		"organization_id": true, "organizationid": true,
		"account_id": true, "accountid": true,
		"workspace_id": true, "workspaceid": true,
	}
	// Disguised spellings of a parameter name (fullwidth,
	// Cyrillic/Greek lookalikes, format characters) are the
	// same parameter a server stack resolves; match on the
	// folded name, fetch by the raw one (review 2026-12-26).
	type qname struct{ raw, folded string }
	names := []qname{}
	for name := range query {
		folded := strings.Map(func(r rune) rune {
			if isFormatRune(r) {
				return -1
			}
			return foldLookalike(r)
		}, name)
		lower := strings.ToLower(folded)
		if lower == "id" || contextNames[lower] ||
			strings.HasSuffix(lower, "_id") ||
			strings.HasSuffix(lower, "-id") ||
			(len(folded) > 2 && (strings.HasSuffix(folded, "Id") ||
				strings.HasSuffix(folded, "ID"))) {
			names = append(names, qname{name, folded})
		}
	}
	rank := func(name string) int {
		lower := strings.ToLower(name)
		switch {
		case lower == "id" || lower == "object_id" ||
			lower == "objectid":
			return 0
		case contextNames[lower]:
			return 2
		default:
			return 1
		}
	}
	sort.Slice(names, func(i, j int) bool {
		if rank(names[i].folded) != rank(names[j].folded) {
			return rank(names[i].folded) < rank(names[j].folded)
		}
		if names[i].folded != names[j].folded {
			return names[i].folded < names[j].folded
		}
		return names[i].raw < names[j].raw
	})
	for _, name := range names {
		raw := foldDigits(strings.Map(foldLookalike, query.Get(name.raw)))
		if numericRe.MatchString(raw) {
			if v, err := strconv.ParseInt(raw, 10, 64); err == nil {
				return name.folded, v, true
			}
		}
	}
	return "", 0, false
}

func foldSegment(seg string) string {
	if len([]rune(seg)) > 128 {
		return "{redacted}"
	}
	if containsSecretShape(seg) || credentialPair(seg) {
		return "{redacted}"
	}
	// A param-wrapped secret ({sk-live-...}) is still a
	// secret; a plain declared param ({userId}) stays.
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2 {
		inner := seg[1 : len(seg)-1]
		if containsSecretShape(inner) || credentialPair(inner) ||
			models.IsTokenPathSegment(inner) || foldSegment(inner) != inner {
			return "{redacted}"
		}
		return seg
	}
	if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
		objectIDRe.MatchString(seg) || shortIDSegment(seg) {
		return "{id}"
	}
	if _, template, ok := segmentID(seg); ok {
		return template
	}
	return models.FoldPathSegment(seg)
}

// credentialPair reports a name=value / name:value
// segment whose name is a credential name, whatever
// shape the value has.
func credentialPair(seg string) bool {
	i := strings.IndexAny(seg, "=:")
	if i <= 0 {
		return false
	}
	name := strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r == '.' {
			return -1
		}
		return r
	}, strings.ToLower(seg[:i]))
	switch name {
	case "password", "passwd", "pwd", "token", "secret",
		"apikey", "auth", "session", "cookie", "bearer",
		"credential", "jsessionid", "accesstoken", "authtoken",
		"clientsecret", "privatekey", "refreshtoken", "otp":
		return true
	}
	return false
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled or glued. A prefix
// counts at a boundary (start, or after a non-alphanumeric
// separator), or glued inside a longer string when the
// suffix is strong enough to be a credential on its own
// (xsk-live-…). A bare substring test redacted ordinary
// words — task-force and risk-management both contain
// "sk-", asian contains "asia" — and, because the family
// string is the aggregation key, merged distinct families
// into one {redacted} family and fabricated walks.
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "akia", "asia", "aiza",
	"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "-----begin",
}

func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		for from := 0; ; {
			i := strings.Index(lowered[from:], prefix)
			if i < 0 {
				break
			}
			i += from
			if secretAt(lowered, i, prefix) {
				return true
			}
			from = i + 1
		}
	}
	return false
}

// secretAt reports whether the prefix occurrence at i is
// a credential shape: boundary-anchored, or glued with a
// suffix no ordinary word carries. The AWS/Google
// prefixes need their key-shaped suffix even at a
// boundary, so the route word "asia" and the label
// "asian-user" stay printable.
func secretAt(lowered string, i int, prefix string) bool {
	boundary := i == 0 || !isAlnumByte(lowered[i-1])
	after := lowered[i+len(prefix):]
	run := 0
	for run < len(after) && isAlnumByte(after[run]) {
		run++
	}
	switch prefix {
	case "akia", "asia":
		return run >= 12
	case "aiza":
		return run >= 20
	case "-----begin":
		return true
	case "sk-":
		return boundary && run >= 1 || run >= 16 ||
			strings.HasPrefix(after, "live-") && len(after) > 9 ||
			strings.HasPrefix(after, "proj-") && len(after) > 9
	default:
		return boundary || run >= 8
	}
}

func isAlnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9'
}

// isFormatRune reports Unicode format/bidi/variation
// characters that render invisibly and must neither
// split aggregation nor reach output.
func isFormatRune(r rune) bool {
	switch {
	case r == 0x00ad || r == 0x034f || r == 0x061c ||
		r == 0x115f || r == 0x1160 || r == 0x17b4 ||
		r == 0x17b5 || r == 0x180e || r == 0x3164 ||
		r == 0xfeff || r == 0xffa0:
		return true
	case r >= 0x200b && r <= 0x200f,
		r >= 0x202a && r <= 0x202e,
		r >= 0x2060 && r <= 0x2064,
		r >= 0x2066 && r <= 0x206f,
		r >= 0xfe00 && r <= 0xfe0f,
		r >= 0xe0001 && r <= 0xe007f,
		r >= 0xe0100 && r <= 0xe01ef:
		return true
	}
	return false
}

var lookalikes = map[rune]rune{
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M',
	'\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
	'\u0425': 'X', '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
	'\u0441': 'c', '\u0445': 'x', '\u0443': 'y', '\u043a': 'k', '\u0456': 'i',
	'\u0455': 's', '\u0458': 'j', '\u04bb': 'h',
	'\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H', '\u0399': 'I',
	'\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P',
	'\u03a4': 'T', '\u03a7': 'X', '\u0396': 'Z', '\u03b1': 'a', '\u03b5': 'e',
	'\u03b9': 'i', '\u03ba': 'k', '\u03bd': 'v', '\u03bf': 'o', '\u03c1': 'p',
	'\u03c4': 't', '\u03c7': 'x', '\u03c9': 'w',
}

// foldLookalike folds fullwidth ASCII and Cyrillic/Greek
// letters that render as Latin ones to the letter they
// imitate, so a confusable spelling cannot split a
// family or an identity.
func foldLookalike(r rune) rune {
	if r >= 0xff01 && r <= 0xff5e {
		return r - 0xfee0
	}
	if r == 0x3000 {
		return ' '
	}
	if folded, ok := lookalikes[r]; ok {
		return folded
	}
	return r
}

// cleanSegment strips control/format characters, folds
// lookalikes and lower-cases one path segment.
func cleanSegment(seg string) string {
	seg = strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, seg)
	return strings.ToLower(foldDigits(seg))
}

// normalizeLabel canonicalises an identity label for
// aggregation: control/format characters go, lookalikes
// fold, case folds, and only the first field counts
// (a trailing forged line never becomes part of it).
// An invisible-only label normalises to empty and is
// unattributed, exactly like a blank label.
func normalizeLabel(raw string) string {
	label := strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return ' '
		}
		if isFormatRune(r) {
			return -1
		}
		return foldLookalike(r)
	}, raw)
	// Full folded label (review 2026-12-27): first
	// field only merged "alice smith"/"alice jones"
	// into one fabricated identity.
	if fields := strings.Fields(label); len(fields) > 0 {
		// Control/format padding ("alice\nFAKE") is
		// injection, one identity; a plain
		// space-separated name is a distinct account.
		for _, r := range raw {
			if r < 0x20 || r == 0x7f {
				return strings.ToLower(fields[0])
			}
		}
		return strings.ToLower(strings.Join(fields, " "))
	}
	return ""
}

// displayLabel renders an identity key for output: a
// token/email/secret-shaped label is redacted and the
// length is bounded. Aggregation always uses the full
// key, so redaction cannot merge distinct identities.
func displayLabel(key string) string {
	if strings.Contains(key, "@") || containsSecretShape(key) ||
		credentialPair(key) ||
		strings.ContainsAny(key, "=:") && models.FoldPathSegment(key) != key ||
		models.IsTokenPathSegment(key) {
		return "{redacted}"
	}
	if runes := []rune(key); len(runes) > 128 {
		return string(runes[:128]) + "\u2026"
	}
	return key
}

func shortIDSegment(seg string) bool {
	// A route word with a single trailing digit (oauth2,
	// http2, html5) is structure, not an ID value: folding
	// it merged distinct families (oauth2 + http2) into
	// one {id} family and fabricated walks. The shared
	// models rule likewise keeps these segments.
	if len(seg) >= 4 && isAlnumByte(seg[len(seg)-1]) &&
		seg[len(seg)-1] >= '0' && seg[len(seg)-1] <= '9' {
		word := true
		for i := 0; i < len(seg)-1; i++ {
			c := seg[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
				word = false
				break
			}
		}
		if word {
			return false
		}
	}
	hasLetter, hasDigit := false, false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	if !hasDigit {
		return false
	}
	if strings.HasPrefix(seg, "-") || strings.ContainsAny(seg, "_.") && hasLetter {
		return true
	}
	return hasLetter && len(seg) >= 5
}

// Entry is one (identity, family) enumeration record.
type Entry struct {
	Identity       string
	Family         string
	Hits           int
	DistinctIDs    int
	LongestRun     int
	MonotonicSteps int
	Successes      int
	Refusals       int
	Verdict        string
	// host is the origin the family was seen on, kept
	// unexported so output never prints it; it makes
	// ordering deterministic when two hosts produce
	// otherwise identical entries. key is the full
	// identity aggregation key, likewise unexported, so
	// two redacted labels still order deterministically
	// without either secret printing.
	host string
	key  string
}

// Detail explains the entry in one sentence. Identity
// and family are re-scrubbed here so even a hand-built
// entry cannot leak a secret-shaped label or smuggle
// format characters into a report.
func (e Entry) Detail() string {
	// Re-normalise the identity exactly as Analyze does,
	// so a hand-built label cannot inject lines or format
	// characters, and re-fold every family segment, so a
	// secret-shaped or raw-ID segment cannot leak.
	identity := displayLabel(normalizeLabel(e.Identity))
	if identity == "" {
		identity = "(unknown)"
	}
	rawFamily := strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || isFormatRune(r) {
			return -1
		}
		return r
	}, e.Family)
	parts := strings.Split(rawFamily, "/")
	for i, part := range parts {
		if part != "" {
			parts[i] = foldSegment(part)
		}
	}
	family := strings.Join(parts, "/")
	if runes := []rune(family); len(runes) > 512 {
		family = string(runes[:512]) + "\u2026"
	}
	// Evidence guards (lane AC): the asserted shape must
	// match the entry's own counts, clamped non-negative.
	clamp := func(n int) int {
		if n < 0 {
			return 0
		}
		return n
	}
	distinct, run, steps := clamp(e.DistinctIDs), clamp(e.LongestRun), clamp(e.MonotonicSteps)
	successes, refusals := clamp(e.Successes), clamp(e.Refusals)
	walkShape := run >= WalkRun || steps >= WalkRun
	switch {
	case e.Verdict == VerdictWalk && distinct >= MinDistinct && walkShape:
		return fmt.Sprintf("%s touched %d distinct IDs in %s with a walk shape (longest consecutive run %d, %d upward +1 steps, %d successes, %d refusals) — a crawler or export looks identical, so ownership decides", identity, distinct, family, run, steps, successes, refusals)
	case e.Verdict == VerdictSpread && distinct >= MinDistinct && !walkShape:
		return fmt.Sprintf("%s touched %d distinct IDs in %s without a sequential shape (%d successes, %d refusals) — wide access worth an ownership check", identity, distinct, family, successes, refusals)
	default:
		return fmt.Sprintf("%s touched %d distinct IDs in %s; shape could not be judged from the recording", identity, distinct, family)
	}
}

// Analyze inventories enumeration patterns in the
// recordings, in verdict-severity order, then family order.
func Analyze(exchanges []models.Exchange) []Entry {
	type entryAgg struct {
		entry    Entry
		seen     map[int64]bool
		sequence []int64
	}
	entries := map[string]*entryAgg{}
	for _, ex := range exchanges {
		family, id, ok := familyOf(ex.URL)
		if !ok {
			continue
		}
		label := normalizeLabel(ex.IdentityLabel)
		if label == "" {
			continue
		}
		host := ""
		if parsed, err := parsePage(ex.URL); err == nil {
			host = originOf(parsed)
		}
		key := label + "\x00" + host + "\x00" + family
		agg, exists := entries[key]
		if !exists {
			agg = &entryAgg{
				entry: Entry{Identity: displayLabel(label), Family: family, host: host, key: label},
				seen:  map[int64]bool{},
			}
			entries[key] = agg
		}
		agg.entry.Hits++
		if !agg.seen[id] {
			agg.seen[id] = true
			agg.sequence = append(agg.sequence, id)
		}
		if ex.Status >= 200 && ex.Status < 300 {
			agg.entry.Successes++
		}
		if ex.Status == 401 || ex.Status == 403 || ex.Status == 404 {
			agg.entry.Refusals++
		}
	}
	out := []Entry{}
	for _, agg := range entries {
		entry := agg.entry
		entry.DistinctIDs = len(agg.seen)
		if entry.DistinctIDs < MinDistinct {
			continue
		}
		ids := make([]int64, 0, len(agg.seen))
		for id := range agg.seen {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		run := 1
		entry.LongestRun = 1
		for i := 1; i < len(ids); i++ {
			if ids[i] == ids[i-1]+1 {
				run++
			} else {
				run = 1
			}
			if run > entry.LongestRun {
				entry.LongestRun = run
			}
		}
		for i := 1; i < len(agg.sequence); i++ {
			if agg.sequence[i-1] != 1<<63-1 && agg.sequence[i] == agg.sequence[i-1]+1 {
				entry.MonotonicSteps++
			}
		}
		if entry.LongestRun >= WalkRun || entry.MonotonicSteps >= WalkRun {
			entry.Verdict = VerdictWalk
		} else {
			entry.Verdict = VerdictSpread
		}
		out = append(out, entry)
	}
	severity := map[string]int{VerdictWalk: 0, VerdictSpread: 1}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		if out[i].Family != out[j].Family {
			return out[i].Family < out[j].Family
		}
		if out[i].Identity != out[j].Identity {
			return out[i].Identity < out[j].Identity
		}
		if out[i].host != out[j].host {
			return out[i].host < out[j].host
		}
		return out[i].key < out[j].key
	})
	return out
}

// originOf renders scheme://host with the effective
// port, so a non-default port is a different origin
// while the default port spelled out merges.
func originOf(parsed *url.URL) string {
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.TrimRight(strings.ToLower(parsed.Hostname()), ".")
	if decoded, err := url.PathUnescape(host); err == nil {
		host = strings.TrimRight(strings.ToLower(decoded), ".")
	}
	// Loopback spellings are one origin, and IP hosts
	// canonicalise (expanded/compressed IPv6 unify, and
	// inet_aton spellings — 2130706433, 0x7f.1, 0177.0.0.1 —
	// resolve to the dotted quad a browser reaches;
	// review 2026-12-26).
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		host = "localhost"
	} else if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	} else if addr, ok := parseAtonHost(host); ok {
		if addr>>24 == 127 {
			host = "localhost"
		} else {
			host = fmt.Sprintf("%d.%d.%d.%d", addr>>24,
				addr>>16&0xff, addr>>8&0xff, addr&0xff)
		}
	}
	port := parsed.Port()
	if trimmed := strings.TrimLeft(port, "0"); trimmed != "" {
		port = trimmed
	} else if port != "" {
		port = "0"
	}
	if port == "" || scheme == "http" && port == "80" ||
		scheme == "https" && port == "443" {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + port
}

// parseAtonHost resolves an inet_aton host spelling
// (1-4 decimal/octal/hex parts) to its IPv4 address.
func parseAtonHost(host string) (uint32, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return 0, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return 0, false
		}
		base, digits := 10, part
		switch {
		case strings.HasPrefix(part, "0x"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		if digits == "" {
			vals[i] = 0
			continue
		}
		var v uint64
		for _, r := range digits {
			var d uint64
			switch {
			case r >= '0' && r <= '9':
				d = uint64(r - '0')
			case r >= 'a' && r <= 'f':
				d = uint64(r-'a') + 10
			default:
				return 0, false
			}
			if d >= uint64(base) {
				return 0, false
			}
			v = v*uint64(base) + d
			if v > 0xffffffff {
				return 0, false
			}
		}
		vals[i] = v
	}
	remaining := 4 - (len(vals) - 1)
	if vals[len(vals)-1] >= 1<<(8*remaining) {
		return 0, false
	}
	var addr uint32
	for i := 0; i < len(vals)-1; i++ {
		if vals[i] > 255 {
			return 0, false
		}
		addr |= uint32(vals[i]) << (24 - 8*i)
	}
	addr |= uint32(vals[len(vals)-1])
	return addr, true
}

// parsePage parses a recorded URL, percent-decoding a
// host Go's parser rejects the way browsers do.
func parsePage(raw string) (*url.URL, error) {
	page, err := url.Parse(raw)
	if err == nil {
		return page, nil
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return page, err
	}
	rest := raw[i+3:]
	authority, suffix := rest, ""
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority, suffix = rest[:end], rest[end:]
	}
	userinfo, hostport := "", authority
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		userinfo, hostport = authority[:at+1], authority[at+1:]
	}
	decoded, derr := url.PathUnescape(hostport)
	if derr != nil || decoded == hostport {
		return page, err
	}
	for _, r := range decoded {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' ||
			r == ':' || r == '[' || r == ']') {
			return page, err
		}
	}
	return url.Parse(raw[:i+3] + userinfo + decoded + suffix)
}
