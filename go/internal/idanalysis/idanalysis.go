// Package idanalysis is identifier-format analysis of the
// object IDs in a recording (Go port).
//
// Tools like IDORalyzer and the GitLab identifier-analysis
// write-ups make the same point from the offensive side: how
// guessable an object ID is decides how a BOLA is exploited in
// practice. A dense sequential integer can be enumerated by
// counting — no leak needed. A UUID cannot; the attacker needs the
// ID handed to them (a list endpoint, a shared reference, another
// response). That difference is prioritisation signal for the
// analyst: test the enumerable families first, and read
// "unguessable" families as leak-driven — where the list/reference
// surface matters more than the detail route.
//
// This module profiles each endpoint family in an OwnershipMap:
// the dominant ID shape, whether the integers are dense enough to
// be enumerable, and a rough entropy estimate for the opaque
// shapes. It is descriptive statistics over IDs the tool already
// observed — no traffic, no guessing, no requests. A
// "predictable" profile is context, never a finding: sequential
// IDs behind a working ownership check are fine, and this module
// claims nothing about any check.
//
// Mirrors b0la_hunt3r/idanalysis.py.
package idanalysis

import (
	"math"
	"math/big"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

var (
	uuidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexRe   = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	tokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,}$`)
	shortRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,15}$`)
	digitRe = regexp.MustCompile(`^[0-9]+$`)
	// Base64 (standard alphabet, optional padding) and JWT
	// shapes are opaque tokens, not "other".
	base64Re = regexp.MustCompile(`^[A-Za-z0-9+/]{16,}={0,2}$`)
	jwtRe    = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	// Prefixed integers: usr_41, ORD-1001, inv-2026-001, -3.
	prefixedRe   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*[-_]|[A-Za-z]+|-)([0-9]+)$`)
	credPrefixRe = regexp.MustCompile(`(?i)^(sk-|sk_live|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xox[baprs]-|AIza[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{12,}|ASIA[0-9A-Z]{12,})`)
	credKVRe     = regexp.MustCompile(`(?i)(^|[-_./])(password|passwd|pwd|token|secret|api[-_]?key|auth|session|cookie|access[-_]?token|refresh[-_]?token|client[-_]?secret|private[-_]?key|bearer|credential)s?\s*[:=]`)
)

var notes = map[string]string{
	"sequential": "Dense integers: anyone who has seen a few IDs can enumerate " +
		"the rest by counting. Prioritise this family — a missing " +
		"ownership check here is exploitable with no other leak.",
	"numeric": "Integers, but the observed sample is sparse or small: gaps " +
		"may be deleted rows, other tenants, or unobserved traffic. " +
		"Treat enumeration as plausible, not proven.",
	"uuid": "UUIDs are unguessable in practice; reaching another user's " +
		"object needs the ID leaked (list endpoints, references in " +
		"other responses), not enumeration.",
	"hex": "Long hex identifiers (ObjectId-style): unguessable by " +
		"counting; exploitation needs a leaked ID.",
	"token": "Long opaque tokens: unguessable by counting; exploitation " +
		"needs a leaked ID.",
	"short": "Short alphanumeric IDs: the space is small enough that " +
		"enumeration is cheap if the endpoint allows it — check " +
		"rate limiting and ownership together.",
	"mixed": "No dominant ID shape in this family — it may aggregate " +
		"several resources, or the sample is too varied to profile.",
	"other": "IDs do not match a known shape; profile by inspection of " +
		"the samples.",
}

// shape classifies one object ID by its format.
func shape(objectID string) string {
	if digitRe.MatchString(objectID) {
		return "numeric"
	}
	if uuidRe.MatchString(objectID) {
		return "uuid"
	}
	// Braced and URN spellings are the same UUID.
	if inner := canonicalUUID(objectID); inner != "" {
		return "uuid"
	}
	if hexRe.MatchString(objectID) {
		return "hex"
	}
	if tokenRe.MatchString(objectID) {
		return "token"
	}
	if base64Re.MatchString(objectID) &&
		strings.ContainsAny(objectID, "+/=") {
		return "token"
	}
	if len(objectID) >= 16 && jwtRe.MatchString(objectID) {
		return "token"
	}
	if shortRe.MatchString(objectID) {
		return "short"
	}
	return "other"
}

// canonicalUUID returns the plain lower-case spelling of
// a UUID in any of its spellings (plain, {braced},
// urn:uuid: — the URN prefix is case-insensitive), or ""
// when the value is not a UUID. Spelling variants of one
// UUID are one ID, never several observations.
func canonicalUUID(objectID string) string {
	inner := objectID
	if len(inner) >= 9 && strings.EqualFold(inner[:9], "urn:uuid:") {
		inner = inner[9:]
	}
	inner = strings.TrimSuffix(strings.TrimPrefix(inner, "{"), "}")
	if uuidRe.MatchString(inner) {
		return strings.ToLower(inner)
	}
	return ""
}

// uuidVersion returns the version nibble of a canonical
// UUID, or 0 when it carries none.
func uuidVersion(canonical string) int {
	if len(canonical) != 36 {
		return 0
	}
	c := canonical[14]
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	}
	return 0
}

// entropyBits is a rough guesswork estimate: per-character
// Shannon entropy of the pooled characters times the median ID
// length.
func entropyBits(ids []string) float64 {
	pooled := strings.Join(ids, "")
	if pooled == "" {
		return 0.0
	}
	counts := make(map[rune]int)
	for _, ch := range pooled {
		counts[ch]++
	}
	total := float64(utf8.RuneCountInString(pooled))
	perChar := 0.0
	runes := make([]rune, 0, len(counts))
	for ch := range counts {
		runes = append(runes, ch)
	}
	sort.Slice(runes, func(i, j int) bool { return runes[i] < runes[j] })
	for _, ch := range runes {
		n := counts[ch]
		p := float64(n) / total
		perChar -= p * math.Log2(p)
	}
	lengths := make([]int, len(ids))
	for i, id := range ids {
		lengths[i] = utf8.RuneCountInString(id)
	}
	sort.Ints(lengths)
	median := lengths[len(lengths)/2]
	return math.Round(perChar*float64(median)*10) / 10
}

// normalizeID folds spelling variants that are not part of the
// ID: surrounding padding, zero-width/format characters, and
// fullwidth or Arabic-Indic digits (Python str.isdigit parity).
func normalizeID(id string) string {
	id = strings.TrimSpace(id)
	// One percent-encoding layer is the URL spelling of
	// the same ID (%34%31 is "41"), never a distinct
	// opaque value (2026-12-29 second pass). A spelling
	// that still carries escapes after one decode is
	// double-encoded and stays as recorded, as does one
	// decoding to a separator or whitespace.
	if strings.Contains(id, "%") {
		if decoded, err := url.PathUnescape(id); err == nil &&
			decoded != "" && !strings.ContainsAny(decoded, "%/\\") &&
			strings.IndexFunc(decoded, unicode.IsSpace) < 0 {
			id = decoded
		}
	}
	return strings.Map(func(r rune) rune {
		switch {
		case unicode.Is(unicode.Cf, r):
			return -1
		case '０' <= r && r <= '９':
			return '0' + (r - '０')
		case '٠' <= r && r <= '٩':
			return '0' + (r - '٠')
		case '۰' <= r && r <= '۹':
			return '0' + (r - '۰')
		}
		return r
	}, id)
}

// gluedSecretRe catches a credential glued inside a
// longer string (xsk-live-…): the prefix alone is not
// enough — task-force contains "sk-" and asian contains
// "asia" — the suffix must be key-shaped.
var gluedSecretRe = regexp.MustCompile(`(?i)(sk-(live|proj)-[A-Za-z0-9_-]{4,}|sk-[A-Za-z0-9]{16,}|(sk_live|rk_live)_[A-Za-z0-9]{8,}|(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|(AKIA|ASIA)[0-9A-Z]{12,}|AIza[A-Za-z0-9_-]{20,}|-----BEGIN)`)

// secretShaped reports whether a sample/family string carries a
// credential shape that must never be printed.
func secretShaped(s string) bool {
	if credPrefixRe.MatchString(s) || credKVRe.MatchString(s) ||
		gluedSecretRe.MatchString(s) {
		return true
	}
	if at := strings.Index(s, "@"); at > 0 &&
		!strings.ContainsAny(s, " /") {
		return true // email-shaped account identifier (dot or not)
	}
	// A credential pair under any name (admin:hunter2,
	// x-api-key=…) the shared segment rule folds is a
	// credential carrier, whatever this module's own
	// name list says (review 2026-12-26).
	if strings.ContainsAny(s, "=:") &&
		models.FoldPathSegment(s) != s {
		return true
	}
	return models.IsTokenPathSegment(s)
}

// displayText neutralises control/format characters (log and
// report spoofing) in a printed string.
func displayText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return '?'
		}
		return r
	}, s)
}

// displaySample renders one sample ID: secret shapes fold to
// {redacted}, controls neutralise, oversized values truncate.
// Ordinary numeric/UUID/hex/short IDs stay inspectable — that
// is what the sample is for.
func displaySample(id string) string {
	if secretShaped(id) {
		return "{redacted}"
	}
	id = displayText(id)
	if utf8.RuneCountInString(id) > 64 {
		return string([]rune(id)[:61]) + "..."
	}
	return id
}

// displayFamily renders the family template with token-shaped
// segments folded, like every other module's template.
func displayFamily(family string) string {
	parts := strings.Split(displayText(family), "/")
	for i, part := range parts {
		if secretShaped(part) {
			parts[i] = "{redacted}"
		} else {
			parts[i] = models.FoldPathSegment(part)
		}
	}
	return strings.Join(parts, "/")
}

// ProfileFamily profiles one endpoint family's observed object IDs.
func ProfileFamily(family string, ids []string) models.IdFamilyProfile {
	// Distinct observations only: blanks are not IDs,
	// padding is not part of an ID, and duplicate or
	// leading-zero spellings of one value must not
	// fabricate density.
	seen := make(map[string]bool, len(ids))
	distinct := make([]string, 0, len(ids))
	for _, id := range ids {
		id = normalizeID(id)
		// A plus-signed integer is the same enumerable
		// integer a server parses (+41 is 41), not an
		// opaque shape (2026-12-29 third pass).
		if len(id) > 1 && id[0] == '+' && digitRe.MatchString(id[1:]) {
			id = id[1:]
		}
		if id == "" {
			// Blank observations keep their historic
			// counting (degenerate family, kind other).
			distinct = append(distinct, id)
			continue
		}
		key := id
		if digitRe.MatchString(id) {
			// Canonical numeric spelling: leading-zero
			// variants are one ID and the sample does not
			// depend on which spelling arrived first.
			id = strings.TrimLeft(id, "0")
			if id == "" {
				id = "0"
			}
			key = "n:" + id
		} else if canonical := canonicalUUID(id); canonical != "" {
			// UUID identity is case- and spelling-
			// insensitive: plain, {braced} and urn:uuid:
			// forms of one UUID are one observation, and
			// the sample shows the plain spelling.
			id = canonical
			key = "uuid:" + id
		} else if isULID(id) {
			// ULID identity is case-insensitive
			// (2026-12-28).
			id = strings.ToUpper(id)
			key = "ulid:" + id
		} else if shape(id) == "hex" {
			// Hex identity is case-insensitive.
			id = strings.ToLower(id)
			key = "hex:" + id
		} else if m := prefixedRe.FindStringSubmatch(id); m != nil {
			// Prefixed integers canonicalise like bare
			// ones: usr_001, usr_01 and usr_1 are one ID,
			// so spelling variants cannot fabricate the
			// density that makes a family "sequential".
			digits := strings.TrimLeft(m[2], "0")
			if digits == "" {
				digits = "0"
			}
			id = m[1] + digits
			key = "p:" + id
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		distinct = append(distinct, id)
	}
	ids = distinct
	counts := make(map[string]int)
	firstSeen := []string{}
	for _, id := range ids {
		kind := shape(id)
		if counts[kind] == 0 {
			firstSeen = append(firstSeen, kind)
		}
		counts[kind]++
	}
	dominant := ""
	dominantCount := 0
	for _, kind := range firstSeen {
		if counts[kind] > dominantCount {
			dominant = kind
			dominantCount = counts[kind]
		}
	}
	kind := dominant
	if len(ids) == 0 || float64(dominantCount)/float64(len(ids)) < 0.6 {
		kind = "mixed"
	}
	sortedIDs := append([]string{}, ids...)
	sort.Strings(sortedIDs)
	sample := []string{}
	shownSeen := map[string]bool{}
	for _, id := range sortedIDs {
		if len(sample) == 3 {
			break
		}
		shown := displaySample(id)
		if !shownSeen[shown] {
			shownSeen[shown] = true
			sample = append(sample, shown)
		}
	}
	profile := models.IdFamilyProfile{
		Family:      displayFamily(family),
		Count:       len(ids),
		Kind:        kind,
		Predictable: false,
		Sample:      sample,
	}
	if kind == "numeric" {
		// big.Int span: int64-extreme values cannot
		// overflow into a fake density. Values past
		// int64 keep the historic degrade (excluded
		// from min/max, never predictable) — and an
		// excluded value also blocks a sequential
		// verdict manufactured from the parseable
		// subset alone (review 2026-12-29).
		values := []*big.Int{}
		excluded := 0
		for _, id := range ids {
			if digitRe.MatchString(id) {
				if n, ok := new(big.Int).SetString(id, 10); ok &&
					n.IsInt64() {
					values = append(values, n)
				} else {
					excluded++
				}
			}
		}
		sort.Slice(values, func(i, j int) bool {
			return values[i].Cmp(values[j]) < 0
		})
		if len(values) > 0 {
			profile.MinID = values[0].String()
			profile.MaxID = values[len(values)-1].String()
			span := new(big.Int).Sub(values[len(values)-1], values[0])
			span.Add(span, big.NewInt(1))
			spanF, _ := new(big.Float).SetInt(span).Float64()
			if excluded == 0 && len(values) >= 3 && spanF > 0 &&
				float64(len(values))/spanF >= 0.5 {
				profile.Kind = "sequential"
				profile.Predictable = true
			}
		}
	}
	if kind != "numeric" {
		// Prefixed integers (usr_41, ORD-1001, -3) are as
		// enumerable as bare ones when one prefix dominates
		// and its trailing integers are dense.
		groups := make(map[string][]*big.Int)
		groupSeen := make(map[string]map[string]bool)
		// A past-int64 value under a prefix blocks a
		// sequential verdict from that prefix's
		// parseable subset, as in the bare branch.
		groupExcluded := make(map[string]bool)
		for _, id := range ids {
			m := prefixedRe.FindStringSubmatch(id)
			if m == nil {
				continue
			}
			if n, ok := new(big.Int).SetString(m[2], 10); !ok ||
				!n.IsInt64() {
				groupExcluded[m[1]] = true
			} else {
				v := n
				if m[1] == "-" {
					v = new(big.Int).Neg(n)
				}
				// Distinct values only: one value spelled
				// several ways is one observation, however
				// it reached the group.
				if groupSeen[m[1]] == nil {
					groupSeen[m[1]] = map[string]bool{}
				}
				if groupSeen[m[1]][v.String()] {
					continue
				}
				groupSeen[m[1]][v.String()] = true
				groups[m[1]] = append(groups[m[1]], v)
			}
		}
		for prefix, values := range groups {
			if len(values) < 3 || len(ids) == 0 ||
				float64(len(values))/float64(len(ids)) < 0.6 {
				continue
			}
			sort.Slice(values, func(i, j int) bool {
				return values[i].Cmp(values[j]) < 0
			})
			profile.Kind = "numeric"
			profile.MinID = values[0].String()
			profile.MaxID = values[len(values)-1].String()
			span := new(big.Int).Sub(values[len(values)-1], values[0])
			span.Add(span, big.NewInt(1))
			spanF, _ := new(big.Float).SetInt(span).Float64()
			if !groupExcluded[prefix] && spanF > 0 &&
				float64(len(values))/spanF >= 0.5 {
				profile.Kind = "sequential"
				profile.Predictable = true
			}
			break
		}
	}
	if profile.Kind != "sequential" {
		profile.EntropyBits = entropyBits(ids)
	}
	profile.Note = notes[profile.Kind]
	if profile.Kind == "numeric" && len(ids) > 0 {
		// Snowflake-style IDs embed a millisecond
		// timestamp (2026-12-28 wave AN): order-revealing,
		// and only worker+sequence bits stay unknown once
		// the creation window is known.
		snowflakes := 0
		for _, id := range ids {
			if isSnowflake(id) {
				snowflakes++
			}
		}
		if float64(snowflakes)/float64(len(ids)) >= 0.6 {
			if profile.EntropyBits > 22 {
				profile.EntropyBits = 22
			}
			profile.Note = "Snowflake-style numeric IDs: the embedded " +
				"millisecond timestamp leaks creation order and narrows " +
				"guessing to the worker/sequence tail within a time " +
				"window — sparse, but order-revealing, not random integers."
		}
	}
	if profile.Kind == "uuid" {
		// Pooled-character entropy overstates a UUID:
		// the hyphens and version/variant nibbles are
		// fixed, so no UUID carries more than 122 bits.
		// Time-ordered versions (v1/v6/v7) carry far
		// less — the timestamp prefix leaks creation
		// order and narrows guessing to a time window,
		// and v1/v6 expose a node ID — so the note and
		// the estimate say so instead of "unguessable".
		if profile.EntropyBits > 122 {
			profile.EntropyBits = 122
		}
		timeOrdered, nodeBased := 0, 0
		for _, id := range ids {
			switch uuidVersion(canonicalUUID(id)) {
			case 1, 6:
				timeOrdered++
				nodeBased++
			case 7:
				timeOrdered++
			}
		}
		if len(ids) > 0 && float64(timeOrdered)/float64(len(ids)) >= 0.6 {
			profile.Note = "Time-ordered UUIDs (v1/v6/v7): the timestamp " +
				"prefix leaks creation order and narrows guessing to a " +
				"time window (v1/v6 also expose a node ID). Leak-driven, " +
				"but order-revealing — not fully unguessable."
			capBits := 74.0 // v7 random tail
			if nodeBased*2 >= timeOrdered {
				capBits = 48 // v1/v6 node + clock sequence
			}
			if profile.EntropyBits > capBits {
				profile.EntropyBits = capBits
			}
		}
	}
	if profile.Kind == "hex" && len(ids) > 0 {
		// A 24-hex ObjectId is not 96 unguessable bits: the
		// first 4 bytes are a creation timestamp, leaving a
		// 5-byte random value and a 3-byte counter. Cap the
		// estimate and say so, like time-ordered UUIDs
		// (review 2026-12-26).
		objectIDs := 0
		for _, id := range ids {
			if len(id) == 24 && shape(id) == "hex" {
				objectIDs++
			}
		}
		if float64(objectIDs)/float64(len(ids)) >= 0.6 {
			if profile.EntropyBits > 64 {
				profile.EntropyBits = 64
			}
			profile.Note = "ObjectId-style hex: the timestamp prefix leaks " +
				"creation order and narrows guessing to the random/counter " +
				"tail — leak-driven, but order-revealing, not fully unguessable."
		}
	}
	if profile.Kind == "token" && len(ids) > 0 {
		// A ULID is 48-bit timestamp + 80 random bits:
		// order-revealing, capped like ObjectIds
		// (2026-12-28).
		ulids := 0
		for _, id := range ids {
			if isULID(id) {
				ulids++
			}
		}
		if float64(ulids)/float64(len(ids)) >= 0.6 {
			if profile.EntropyBits > 80 {
				profile.EntropyBits = 80
			}
			profile.Note = "ULID-style tokens: the timestamp prefix leaks " +
				"creation order and narrows guessing to the 80-bit random " +
				"tail — leak-driven, but order-revealing, not fully unguessable."
		}
	}
	return profile
}

// ProfileFamilies profiles every endpoint family in the ownership
// map, in family-name order. Families the map keys by extraction
// route (`<family>#<field path>` for body-extracted IDs) are merged
// back into their base family — the analyst thinks in resources,
// not in which JSON field an ID was read from.
func ProfileFamilies(omap *ownership.OwnershipMap) []models.IdFamilyProfile {
	if omap == nil {
		return nil
	}
	merged := make(map[string][]string)
	for family, ids := range omap.Families() {
		base := family
		if i := strings.Index(family, "#"); i >= 0 {
			// Only an extraction field path (dot-joined
			// keys, never a path) merges into the base. A
			// literal # inside a path segment
			// (api/a#b/{id}) is a different resource and
			// must not pool with api/a (review 2026-12-26).
			if suffix := family[i+1:]; suffix != "" &&
				!strings.Contains(suffix, "/") {
				base = family[:i]
			}
		}
		merged[base] = append(merged[base], ids...)
	}
	families := make([]string, 0, len(merged))
	for family := range merged {
		families = append(families, family)
	}
	sort.Strings(families)
	profiles := make([]models.IdFamilyProfile, 0, len(families))
	for _, family := range families {
		seen := make(map[string]bool)
		unique := []string{}
		for _, id := range merged[family] {
			if !seen[id] {
				seen[id] = true
				unique = append(unique, id)
			}
		}
		sort.Strings(unique)
		profiles = append(profiles, ProfileFamily(family, unique))
	}
	return profiles
}
