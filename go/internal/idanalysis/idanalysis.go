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
	"regexp"
	"sort"
	"strings"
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
	if hexRe.MatchString(objectID) {
		return "hex"
	}
	if tokenRe.MatchString(objectID) {
		return "token"
	}
	if shortRe.MatchString(objectID) {
		return "short"
	}
	return "other"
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
	for _, n := range counts {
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

// ProfileFamily profiles one endpoint family's observed object IDs.
func ProfileFamily(family string, ids []string) models.IdFamilyProfile {
	// Distinct observations only: blanks are not IDs,
	// padding is not part of an ID, and duplicate or
	// leading-zero spellings of one value must not
	// fabricate density.
	seen := make(map[string]bool, len(ids))
	distinct := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			// Blank observations keep their historic
			// counting (degenerate family, kind other).
			distinct = append(distinct, id)
			continue
		}
		key := id
		if digitRe.MatchString(id) {
			key = "n:" + strings.TrimLeft(id, "0")
			if key == "n:" {
				key = "n:0"
			}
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
	sample := sortedIDs
	if len(sample) > 3 {
		sample = sample[:3]
	}
	profile := models.IdFamilyProfile{
		Family:      family,
		Count:       len(ids),
		Kind:        kind,
		Predictable: false,
		Sample:      sample,
	}
	if kind == "numeric" {
		// big.Int span: int64-extreme values cannot
		// overflow into a fake density. Values past
		// int64 keep the historic degrade (excluded
		// from min/max, never predictable).
		values := []*big.Int{}
		for _, id := range ids {
			if digitRe.MatchString(id) {
				if n, ok := new(big.Int).SetString(id, 10); ok &&
					n.IsInt64() {
					values = append(values, n)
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
			if len(values) >= 3 && spanF > 0 &&
				float64(len(values))/spanF >= 0.5 {
				profile.Kind = "sequential"
				profile.Predictable = true
			}
		}
	}
	if profile.Kind != "sequential" {
		profile.EntropyBits = entropyBits(ids)
	}
	profile.Note = notes[profile.Kind]
	return profile
}

// ProfileFamilies profiles every endpoint family in the ownership
// map, in family-name order. Families the map keys by extraction
// route (`<family>#<field path>` for body-extracted IDs) are merged
// back into their base family — the analyst thinks in resources,
// not in which JSON field an ID was read from.
func ProfileFamilies(omap *ownership.OwnershipMap) []models.IdFamilyProfile {
	merged := make(map[string][]string)
	for family, ids := range omap.Families() {
		base := strings.SplitN(family, "#", 2)[0]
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
