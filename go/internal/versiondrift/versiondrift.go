// Package versiondrift is the API-version drift inventory
// over recorded traffic: the extra-session build of
// 2026-12-08, from that afternoon's research note
// (hidden_files/research/bola-extra-research-20261208.md §1).
//
// Version drift is a classic authorisation bypass: a
// low-privileged user is refused on /api/v2/images but served
// on the unversioned /api/images, because the check was
// applied only on routes matching the version segment and
// the legacy fallback never got it. Old versions deprecated
// but still deployed are the recurring shape — OWASP API9
// improper inventory management. The shadow module already
// inventories routes the spec does not declare; this module
// inventories the version axis of the routes recordings
// actually show.
//
// For each version-stripped family (the path template with
// ID-shaped segments collapsed and the version segment
// removed), the module records the variants observed —
// v1, v2, v2.7, beta, legacy, or unversioned — with each
// variant's identities, successes and refusals. The signal
// is asymmetry: one variant refuses (401/403/404) while
// another serves successes and never refuses. That is the
// version-stripping shape, measurable offline: the check
// exists somewhere in the family, and one variant shows no
// evidence of it.
//
// A version segment is v<digits> with an optional .<digits>
// suffix (v2, v2.7, v4.0), or the named legacy/beta. Only
// the first version segment in a path is treated as the
// variant marker. Families observed under a single variant
// are not reported — one version is not drift — but the CLI
// counts them.
//
// Verdicts per multi-variant family:
//   - version_asymmetry: at least one variant refused and
//     at least one other variant served successes with no
//     refusal ever — the bypass shape.
//   - version_uniform: multiple variants, no such asymmetry
//     (every variant refused at least once, or none did).
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants/secondpath/bulk/
// actionlevel/shadow rule. Variants may serve different
// data, the refusing variant may refuse for unrelated
// reasons, and the open variant may check ownership
// perfectly. Confirmation needs cross-identity probes
// against each variant (Week 3 traffic, stopped by the
// user) and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated. Values are never
// recorded — only templates, variants, identities and
// counts.
package versiondrift

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
	versionRe  = regexp.MustCompile(`^v\d+(\.\d+)?$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictAsymmetry = "version_asymmetry"
	VerdictUniform   = "version_uniform"
)

// VariantUnversioned names the variant with no version
// segment in its path.
const VariantUnversioned = "unversioned"

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func isVersionSegment(segment string) bool {
	lowered := strings.ToLower(segment)
	return versionRe.MatchString(lowered) || lowered == "beta" || lowered == "legacy"
}

func isRefusal(status int) bool {
	return status == 401 || status == 403 || status == 404
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// familyOf derives the version-stripped family template and
// the variant from a URL path: ID-shaped segments collapse
// to {id}, and the first version segment is removed and
// named as the variant (unversioned when there is none).
func familyOf(rawURL string) (template, variant string) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/", VariantUnversioned
	}
	segments := []string{}
	variant = VariantUnversioned
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		if variant == VariantUnversioned && isVersionSegment(seg) {
			variant = strings.ToLower(seg)
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/"), variant
}

// Variant is one version variant's record within a family.
type Variant struct {
	Name       string
	Hits       int
	Identities []string
	Successes  int
	Refusals   int
	Methods    []string
}

// Family is one version-stripped family's drift record:
// its variants and the verdict. Only multi-variant families
// are reported.
type Family struct {
	Template string
	Variants []Variant
	Verdict  string
}

// Detail explains the family in one sentence.
func (f Family) Detail() string {
	names := []string{}
	for _, v := range f.Variants {
		names = append(names, v.Name)
	}
	if f.Verdict == VerdictAsymmetry {
		open, refusing := []string{}, []string{}
		for _, v := range f.Variants {
			if v.Successes > 0 && v.Refusals == 0 {
				open = append(open, v.Name)
			}
			if v.Refusals > 0 {
				refusing = append(refusing, v.Name)
			}
		}
		return fmt.Sprintf("%s is served under %s; variant(s) %s refuse while %s serve with no refusal ever observed — the version-stripping bypass shape: the check exists somewhere in the family and one variant shows no evidence of it", f.Template, strings.Join(names, ", "), strings.Join(refusing, ", "), strings.Join(open, ", "))
	}
	return fmt.Sprintf("%s is served under %s with no refusal asymmetry between variants", f.Template, strings.Join(names, ", "))
}

// Analyze inventories version drift in the recordings:
// multi-variant families in verdict-severity order, then
// template order. Single-variant families are omitted.
func Analyze(exchanges []models.Exchange) []Family {
	type variantAgg struct {
		variant    Variant
		identities map[string]bool
		methods    map[string]bool
	}
	families := map[string]map[string]*variantAgg{}
	for _, ex := range exchanges {
		template, variant := familyOf(ex.URL)
		byVariant, ok := families[template]
		if !ok {
			byVariant = map[string]*variantAgg{}
			families[template] = byVariant
		}
		agg, ok := byVariant[variant]
		if !ok {
			agg = &variantAgg{
				variant:    Variant{Name: variant},
				identities: map[string]bool{},
				methods:    map[string]bool{},
			}
			byVariant[variant] = agg
		}
		agg.variant.Hits++
		agg.identities[ex.IdentityLabel] = true
		agg.methods[strings.ToUpper(ex.Method)] = true
		if isSuccess(ex.Status) {
			agg.variant.Successes++
		}
		if isRefusal(ex.Status) {
			agg.variant.Refusals++
		}
	}
	out := []Family{}
	for template, byVariant := range families {
		if len(byVariant) < 2 {
			continue
		}
		family := Family{Template: template}
		anyRefusal, anyOpen := false, false
		for _, agg := range byVariant {
			agg.variant.Identities = sortedKeys(agg.identities)
			agg.variant.Methods = sortedKeys(agg.methods)
			family.Variants = append(family.Variants, agg.variant)
			if agg.variant.Refusals > 0 {
				anyRefusal = true
			}
			if agg.variant.Successes > 0 && agg.variant.Refusals == 0 {
				anyOpen = true
			}
		}
		sort.Slice(family.Variants, func(i, j int) bool {
			return variantRank(family.Variants[i].Name) < variantRank(family.Variants[j].Name)
		})
		if anyRefusal && anyOpen {
			family.Verdict = VerdictAsymmetry
		} else {
			family.Verdict = VerdictUniform
		}
		out = append(out, family)
	}
	severity := map[string]int{VerdictAsymmetry: 0, VerdictUniform: 1}
	sort.Slice(out, func(i, j int) bool {
		if severity[out[i].Verdict] != severity[out[j].Verdict] {
			return severity[out[i].Verdict] < severity[out[j].Verdict]
		}
		return out[i].Template < out[j].Template
	})
	return out
}

// variantRank orders variants oldest-first for reporting:
// legacy, beta, unversioned, then numeric versions by
// their version string.
func variantRank(name string) string {
	switch name {
	case "legacy":
		return "0-legacy"
	case "beta":
		return "1-beta"
	case VariantUnversioned:
		return "2-unversioned"
	default:
		// Numeric versions oldest-first: v2 < v2.9 <
		// v2.10 < v10 (zero-padded components).
		parts := strings.Split(strings.TrimPrefix(name, "v"), ".")
		padded := make([]string, len(parts))
		for i, part := range parts {
			padded[i] = fmt.Sprintf("%08s", part)
		}
		return "3-" + strings.Join(padded, ".")
	}
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
