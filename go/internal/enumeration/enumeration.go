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
	"fmt"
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
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		if seg != "" {
			segments = append(segments, strings.ToLower(seg))
		}
	}
	lastNumeric := -1
	var value int64
	for i, seg := range segments {
		candidate := seg
		if j := strings.LastIndex(candidate, "."); j > 0 {
			candidate = candidate[:j]
		}
		if numericRe.MatchString(candidate) {
			if v, err := strconv.ParseInt(candidate, 10, 64); err == nil {
				lastNumeric, value = i, v
			}
		}
	}
	if lastNumeric < 0 {
		// Query-carried ID walk (?id=1..6).
		for _, name := range []string{"id", "user_id", "userid", "userId", "object_id", "objectId"} {
			if raw := parsed.Query().Get(name); numericRe.MatchString(raw) {
				if v, err := strconv.ParseInt(raw, 10, 64); err == nil {
					parts := []string{}
					for _, seg := range segments {
						parts = append(parts, foldSegment(seg))
					}
					return "/" + strings.Join(parts, "/") + "?id={id}", v, true
				}
			}
		}
		return "", 0, false
	}
	parts := []string{}
	for _, seg := range segments[:lastNumeric] {
		parts = append(parts, foldSegment(seg))
	}
	return "/" + strings.Join(parts, "/") + "/{id}", value, true
}

func foldSegment(seg string) string {
	if numericRe.MatchString(seg) || uuidRe.MatchString(seg) ||
		objectIDRe.MatchString(seg) || shortIDSegment(seg) {
		return "{id}"
	}
	return models.FoldPathSegment(seg)
}

func shortIDSegment(seg string) bool {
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
	// otherwise identical entries.
	host string
}

// Detail explains the entry in one sentence.
func (e Entry) Detail() string {
	switch e.Verdict {
	case VerdictWalk:
		return fmt.Sprintf("%s touched %d distinct IDs in %s with a walk shape (longest consecutive run %d, %d upward +1 steps, %d successes, %d refusals) — a crawler or export looks identical, so ownership decides", e.Identity, e.DistinctIDs, e.Family, e.LongestRun, e.MonotonicSteps, e.Successes, e.Refusals)
	case VerdictSpread:
		return fmt.Sprintf("%s touched %d distinct IDs in %s without a sequential shape (%d successes, %d refusals) — wide access worth an ownership check", e.Identity, e.DistinctIDs, e.Family, e.Successes, e.Refusals)
	default:
		return fmt.Sprintf("%s touched %d distinct IDs in %s; shape could not be judged from the recording", e.Identity, e.DistinctIDs, e.Family)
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
		label := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			if r >= 0x200b && r <= 0x200d || r == 0xfeff {
				return -1
			}
			return r
		}, strings.TrimSpace(ex.IdentityLabel))
		if fields := strings.Fields(label); len(fields) > 0 {
			label = fields[0]
		}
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
				entry: Entry{Identity: label, Family: family, host: host},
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
		return out[i].host < out[j].host
	})
	return out
}

// originOf renders scheme://host with the effective
// port, so a non-default port is a different origin
// while the default port spelled out merges.
func originOf(parsed *url.URL) string {
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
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
