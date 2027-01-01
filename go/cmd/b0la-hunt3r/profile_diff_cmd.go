package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/profilediff"
)

// cmdProfileDiff compares two recorded response bodies
// under a content-type normalisation profile
// (internal/profilediff over differ.DiffAs): the profile
// is detected from --content-type unless --profile
// overrides it (--profile auto keeps detection, since
// auto means "detect"). Triage only — profile equality
// is never identical-private-body proof, and the
// honesty note travels with every result, text or JSON.
//
// Exit codes are diff(1)-style: 0 equal, 1 different,
// 2 usage/input error. Bodies are never echoed: text
// output carries verdict, profile and difference
// paths/kinds only; the sole body-derived text anywhere
// is differ's normalised, truncated excerpts inside
// the JSON differences, exactly as profilediff returns
// them.
const profileDiffUsage = "usage: b0la-hunt3r profile-diff [--profile <auto|json|html|xml|form|text>] [--content-type <type>] [--baseline <file> ...] [--json] <a-file> <b-file>"

func cmdProfileDiff(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	profileName, contentType := "", ""
	profileSet, contentTypeSet, asJSON := false, false, false
	var files, baselineFiles []string
	seenFlag := map[string]bool{}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if !strings.HasPrefix(arg, "--") {
			files = append(files, arg)
			continue
		}
		// Value flags accept --name=value (house rule,
		// wave 12; glued form added lane I 2026-12-31).
		// A glued value on --json stays a usage error.
		name, gluedValue, glued := strings.Cut(arg, "=")
		if seenFlag[name] && name != "--baseline" {
			fmt.Fprintln(stderr, profileDiffUsage)
			return 2
		}
		seenFlag[name] = true
		value := gluedValue
		if !glued && name != "--json" {
			if i+1 >= len(argv) || strings.HasPrefix(argv[i+1], "--") {
				fmt.Fprintln(stderr, profileDiffUsage)
				return 2
			}
			value = argv[i+1]
		}
		switch name {
		case "--baseline":
			if value == "" {
				fmt.Fprintln(stderr, profileDiffUsage)
				return 2
			}
			if !glued {
				i++
			}
			baselineFiles = append(baselineFiles, value)
		case "--profile", "--content-type":
			if value == "" {
				fmt.Fprintln(stderr, profileDiffUsage)
				return 2
			}
			if name == "--profile" {
				profileName, profileSet = value, true
			} else {
				contentType, contentTypeSet = value, true
			}
			if !glued {
				i++
			}
		case "--json":
			if glued {
				fmt.Fprintln(stderr, profileDiffUsage)
				return 2
			}
			asJSON = true
		default:
			// Never echo the argument: an unknown
			// --flag=value would write the value to
			// stderr/logs.
			fmt.Fprintln(stderr, profileDiffUsage)
			return 2
		}
	}
	if len(files) != 2 {
		fmt.Fprintln(stderr, profileDiffUsage)
		return 2
	}
	profile := differ.ProfileAuto
	if profileSet {
		parsed, err := profilediff.ParseProfile(profileName)
		if err != nil || strings.TrimSpace(profileName) == "" {
			// The supplied value is withheld (it is
			// inside ParseProfile's error); the valid
			// set is the message.
			fmt.Fprintln(stderr, "ERROR: unknown profile (want auto, json, html, xml, form or text)")
			return 2
		}
		profile = parsed
	}
	if contentTypeSet && strings.TrimSpace(contentType) == "" {
		fmt.Fprintln(stderr, "ERROR: --content-type must not be blank")
		return 2
	}
	// The supplied type is reported back in the result;
	// a value carrying terminal escapes, newlines or bidi
	// controls is not a Content-Type and must not reach
	// stdout/logs raw (review3 2026-12-22).
	if contentTypeSet && (len(contentType) > 512 ||
		strings.IndexFunc(contentType, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
				r == '\u2028' || r == '\u2029'
		}) >= 0) {
		fmt.Fprintln(stderr, "ERROR: --content-type is not a valid content type")
		return 2
	}
	bodies := make([]string, 2)
	for i, path := range files {
		raw, err := readFileCapped(path, 8<<20)
		if err != nil {
			// Generic only: the error carries the
			// supplied path, which may hold escapes
			// or secret-shaped text (review3
			// 2026-12-22; same discipline as
			// report-lint/negtest).
			fmt.Fprintln(stderr, "ERROR: cannot read input file")
			return 2
		}
		bodies[i] = string(raw)
	}
	var headers map[string]string
	if contentTypeSet {
		headers = map[string]string{"Content-Type": contentType}
	}
	var result profilediff.Result
	if profileSet && profile != differ.ProfileAuto {
		// Explicit non-auto profile overrides
		// Content-Type detection; the type is still
		// reported in the result.
		result = profilediff.CompareAs(profile, headers, bodies[0], bodies[1])
	} else {
		result = profilediff.Compare(headers, bodies[0], bodies[1])
	}
	// Learned-variance advisory (2026-12-26): with at
	// least three same-identity baseline bodies, learn
	// which paths vary on their own and report whether
	// the pair differs only there. Advisory only — the
	// exit code stays the profile-diff verdict, and
	// neither verdict confirms a finding.
	var variance *differ.VarianceProfile
	var varianceEq bool
	var varianceDiffs []string
	if len(baselineFiles) > 0 {
		if len(baselineFiles) < 3 {
			fmt.Fprintln(stderr, "ERROR: --baseline needs at least 3 same-identity baseline files")
			return 2
		}
		samples := make([]string, 0, len(baselineFiles))
		for _, path := range baselineFiles {
			raw, err := readFileCapped(path, 8<<20)
			if err != nil {
				fmt.Fprintln(stderr, "ERROR: cannot read baseline file")
				return 2
			}
			samples = append(samples, string(raw))
		}
		prof, err := differ.LearnVariance(samples)
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
		eq, diffs, err := prof.Equivalent(bodies[0], bodies[1])
		if err != nil {
			fmt.Fprintf(stderr, "ERROR: variance comparison: %v\n", err)
			return 2
		}
		variance, varianceEq, varianceDiffs = &prof, eq, diffs
	}
	if asJSON {
		if variance != nil {
			raw, err := json.Marshal(result)
			if err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
			var view map[string]any
			if err := json.Unmarshal(raw, &view); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
			view["variance"] = map[string]any{
				"profile": variance, "equivalent": varianceEq,
				"non_volatile_differences": varianceDiffs,
			}
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(view); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
		} else {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(result); err != nil {
				fmt.Fprintf(stderr, "ERROR: %v\n", err)
				return 2
			}
		}
	} else {
		shownType := result.ContentType
		if shownType == "" {
			shownType = "-"
		}
		fmt.Fprintln(stdout, "Profile diff (triage only)")
		fmt.Fprintf(stdout, "  verdict=%s profile=%s content_type=%s difference_count=%d triage_only=%v\n",
			result.Verdict, result.Profile, reportLintCell(shownType),
			result.DifferenceCount, result.TriageOnly)
		for _, d := range result.Differences {
			// Path and kind only — never the
			// excerpts in text mode. Both are
			// body-derived, so control/format
			// characters are neutralised.
			fmt.Fprintf(stdout, "  - %s (%s)\n",
				reportLintCell(d.Path), reportLintCell(d.Kind))
		}
		fmt.Fprintf(stdout, "  note: %s\n", result.HonestyNote)
		if variance != nil {
			fmt.Fprintf(stdout, "  variance: samples=%d volatile=%v refused=%v equivalent=%v non_volatile_differences=%v\n",
				variance.Samples, variance.VolatilePaths, variance.RefusedPaths,
				varianceEq, varianceDiffs)
			fmt.Fprintf(stdout, "  variance note: %s\n", variance.Notice)
		}
	}
	if result.Equal {
		return 0
	}
	return 1
}
