package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mutationaudit"
)

// cmdMutationAudit is CLI 206 (2027-01-01, Week 5 day 3):
// offline confirmation audit for mutation round-2
// attempts. Confirmed only on marker/state effect.
func cmdMutationAudit(argv []string, stdout, stderr io.Writer) int {
	const usage = "usage: b0la-hunt3r mutation-audit [--json] [--fail-on-confirmed] [--fail-on-inconclusive] [--max-confirmed <n>] <cases.json>"
	jsonOut := false
	opts := mutationaudit.Options{}
	var positional []string
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		switch {
		case arg == "--json":
			if jsonOut {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			jsonOut = true
		case arg == "--fail-on-confirmed":
			if opts.FailOnConfirmed {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnConfirmed = true
		case arg == "--fail-on-inconclusive":
			if opts.FailOnInconclusive {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.FailOnInconclusive = true
		case arg == "--max-confirmed" || strings.HasPrefix(arg, "--max-confirmed="):
			if opts.MaxSet {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			v := strings.TrimPrefix(arg, "--max-confirmed=")
			if arg == "--max-confirmed" {
				if i+1 >= len(argv) {
					fmt.Fprintln(stderr, usage)
					return 2
				}
				i++
				v = argv[i]
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				fmt.Fprintln(stderr, usage)
				return 2
			}
			opts.MaxConfirmed, opts.MaxSet = n, true
		case strings.HasPrefix(arg, "-"):
			fmt.Fprintln(stderr, usage)
			return 2
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) != 1 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	raw, err := readBounded(positional[0], 32<<20)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: cannot read cases: %s\n", errNoEcho(err, positional[0]))
		return 2
	}
	in, err := mutationaudit.ParseInput(raw)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	rep, err := mutationaudit.Build(in, opts)
	if err != nil {
		fmt.Fprintf(stderr, "ERROR: %v\n", err)
		return 2
	}
	redactMutationAuditMarkers(&rep, in)
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		// Build then write once, checking the write: a
		// failed text write is exit 2 like the JSON path,
		// never a success/gate claim for a report nobody
		// received (lane F 2027-01-01).
		var b strings.Builder
		for _, line := range strings.SplitAfter(mutationaudit.RenderText(rep), "\n") {
			trimmed := strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(trimmed, "B0LA-HUNT3R mutation"):
				fmt.Fprintln(&b, "\033[36m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "confirmed "):
				fmt.Fprintln(&b, "\033[31m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "inconclusive "), strings.HasPrefix(trimmed, "already_accessible "), strings.HasPrefix(trimmed, "accepted_no_effect "):
				fmt.Fprintln(&b, "\033[33m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "enforced "), strings.HasPrefix(trimmed, "spec_behaviour "):
				fmt.Fprintln(&b, "\033[32m\033[1m"+trimmed+"\033[0m")
			case trimmed == "gate: PASS":
				fmt.Fprintln(&b, "\033[32m\033[1m"+trimmed+"\033[0m")
			case strings.HasPrefix(trimmed, "gate: TRIPPED"):
				fmt.Fprintln(&b, "\033[31m\033[1m"+trimmed+"\033[0m")
			default:
				fmt.Fprint(&b, line)
			}
		}
		if _, err := io.WriteString(stdout, b.String()); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	}
	if rep.Gate.Tripped {
		return 1
	}
	return 0
}

// redactMutationAuditMarkers strips declared private
// markers and planted values from the report before it
// is printed, in text or JSON (lane B 2027-01-01).
// Rows carry no body text, but a label or path could
// equal or embed a marker — including a case variant,
// a URL-escaped form in a path, or the JSON-escaped
// form — and a recorded path query/fragment can carry
// a session token, so both are scrubbed here. A marker
// declared in one case must not leak through another
// case's row, so every case's markers apply to every
// row. Redaction is case-insensitive, longest form
// first so overlapping markers redact whole, and
// counts/verdicts/gate are untouched. Notice/Reason
// are fixed producer text a marker could merely be a
// substring of; redacting those would break the report
// schema the client-report conversion recounts.
func redactMutationAuditMarkers(rep *mutationaudit.Report, in mutationaudit.Input) {
	seen := map[string]bool{}
	var forms []string
	add := func(form string) {
		if form != "" && !seen[form] {
			seen[form] = true
			forms = append(forms, form)
		}
	}
	for _, c := range in.Cases {
		for _, m := range append(append([]string{}, c.PrivateMarkers...), c.PlantedValue) {
			if m == "" {
				continue
			}
			add(m)
			add(url.QueryEscape(m))
			add(url.PathEscape(m))
			add(html.EscapeString(m))
			if b, err := json.Marshal(m); err == nil && len(b) >= 2 {
				add(string(b[1 : len(b)-1]))
			}
		}
	}
	sort.Slice(forms, func(i, j int) bool { return len(forms[i]) > len(forms[j]) })
	// One combined pattern, not one compile per form: a
	// large recorded file can declare thousands of
	// distinct markers, and per-form compiles plus
	// per-row scans over every pattern would dominate
	// the run. Longest() gives leftmost-longest
	// matching, so overlapping markers redact whole.
	var pattern *regexp.Regexp
	if len(forms) > 0 {
		quoted := make([]string, len(forms))
		for i, f := range forms {
			quoted[i] = regexp.QuoteMeta(f)
		}
		pattern = regexp.MustCompile("(?i)(?:" + strings.Join(quoted, "|") + ")")
		pattern.Longest()
	}
	redact := func(s string) string {
		if pattern == nil {
			return s
		}
		// Iterate: the placeholder itself can contain the
		// marker (marker "redacted" or "[redacted]"), and
		// removing a marker can join its neighbours into
		// the marker again. Later passes remove outright,
		// which strictly shrinks the string, so this
		// terminates with no marker form left.
		// Percent-encoded spellings (including double
		// encoding) decode to the marker without matching
		// it raw; empty the field and let the caller
		// substitute a safe label.
		if strings.Contains(s, "%") {
			decoded := s
			for i := 0; i < 3; i++ {
				next, err := url.PathUnescape(decoded)
				if err != nil || next == decoded {
					break
				}
				decoded = next
				if pattern.MatchString(decoded) {
					return ""
				}
			}
			if q, err := url.QueryUnescape(s); err == nil &&
				q != s && pattern.MatchString(q) {
				return ""
			}
		}
		for pass := 0; pass < 64; pass++ {
			if !pattern.MatchString(s) {
				return s
			}
			replacement := "[redacted]"
			if pass > 0 {
				replacement = ""
			}
			s = pattern.ReplaceAllString(s, replacement)
		}
		return s
	}
	// candidate builds a marker-free replacement label
	// for a field redaction emptied or duplicated, so a
	// genuine report still passes the strict report
	// recount (non-empty labels, unique ids, /-paths).
	candidate := func(bases []string, taken map[string]bool) string {
		for _, base := range bases {
			for _, unit := range []string{"-x", "-y", "-q", "-7", "_a"} {
				cand := base
				for i := 0; i < 40; i++ {
					if !taken[strings.ToLower(cand)] && redact(cand) == cand {
						return cand
					}
					cand += unit
				}
			}
		}
		// Fallback: a short candidate cannot contain a
		// marker (markers are at least 8 bytes), and the
		// taken set is bounded by the row count, so this
		// search always finds a free label.
		prefix := "c"
		if strings.HasPrefix(bases[0], "/") {
			prefix = "/c"
		}
		for n := 0; ; n++ {
			cand := fmt.Sprintf("%s%d", prefix, n)
			if !taken[strings.ToLower(cand)] && redact(cand) == cand {
				return cand
			}
		}
	}
	seenID := map[string]bool{}
	for i := range rep.Rows {
		r := &rep.Rows[i]
		// Query/fragment never print: a recorded path can
		// carry a token there, and the row id/index already
		// identify the case.
		if cut := strings.IndexAny(r.Path, "?#"); cut >= 0 {
			r.Path = r.Path[:cut]
		}
		r.ID = redact(r.ID)
		r.Path = redact(r.Path)
		r.Owner = redact(r.Owner)
		r.Attacker = redact(r.Attacker)
		if r.ID == "" || seenID[strings.ToLower(r.ID)] {
			r.ID = candidate([]string{
				fmt.Sprintf("case-%d", r.Index),
				fmt.Sprintf("row-%d", r.Index),
				fmt.Sprintf("item-%d", r.Index),
			}, seenID)
		}
		seenID[strings.ToLower(r.ID)] = true
		if r.Path == "" || !strings.HasPrefix(r.Path, "/") {
			r.Path = candidate([]string{
				fmt.Sprintf("/case-%d", r.Index),
				fmt.Sprintf("/row-%d", r.Index),
			}, nil)
		}
		if r.Owner == "" {
			r.Owner = candidate([]string{
				fmt.Sprintf("owner-%d", r.Index),
				fmt.Sprintf("holder-%d", r.Index),
			}, nil)
		}
		if r.Attacker == "" {
			r.Attacker = candidate([]string{
				fmt.Sprintf("attacker-%d", r.Index),
				fmt.Sprintf("actor-%d", r.Index),
			}, nil)
		}
	}
}
