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
const profileDiffUsage = "usage: b0la-hunt3r profile-diff [--profile <auto|json|html|xml|form|text>] [--content-type <type>] [--json] <a-file> <b-file>"

func cmdProfileDiff(argv []string, stdout, stderr io.Writer) int {
	profileName, contentType := "", ""
	profileSet, contentTypeSet, asJSON := false, false, false
	var files []string
	seenFlag := map[string]bool{}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if !strings.HasPrefix(arg, "--") {
			files = append(files, arg)
			continue
		}
		if seenFlag[arg] {
			fmt.Fprintln(stderr, profileDiffUsage)
			return 2
		}
		seenFlag[arg] = true
		switch arg {
		case "--profile", "--content-type":
			if i+1 >= len(argv) || strings.HasPrefix(argv[i+1], "--") {
				fmt.Fprintln(stderr, profileDiffUsage)
				return 2
			}
			if arg == "--profile" {
				profileName, profileSet = argv[i+1], true
			} else {
				contentType, contentTypeSet = argv[i+1], true
			}
			i++
		case "--json":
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
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(result); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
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
	}
	if result.Equal {
		return 0
	}
	return 1
}
