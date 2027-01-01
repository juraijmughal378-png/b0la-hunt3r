package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/soft200"
)

// cmdSoft200Judge wires internal/soft200's
// JudgeEnforcement as the `soft200-judge` subcommand: it
// classifies one recorded cross-identity response against
// the owner's baseline from a JSON file
// ({"owner":{"status":N,"body":"..."},
// "cross":{"status":N,"body":"..."},"canary":"..."}).
// A soft-200 error body is enforced, never a bypass; a
// bypass needs deterministic proof (canary marker or an
// identical private body); anything undecidable stays
// inconclusive rather than guessed. It sends nothing —
// a judge over recorded responses, not a probe.
//
// Exit codes: 0 enforced, 1 bypassed, 3 inconclusive,
// 2 usage/input error. Bodies and the canary are never
// echoed: output carries only the verdict, rule, reason
// and soft200 flag, and parse failures report a fixed
// message.
const soft200JudgeUsage = "usage: b0la-hunt3r soft200-judge [--json] <responses.json>"

// soft200InputJSON is the on-disk shape. The soft200
// package structs carry no JSON tags, so the file format
// is defined here and mapped field by field.
type soft200InputJSON struct {
	Owner  soft200ResponseJSON `json:"owner"`
	Cross  soft200ResponseJSON `json:"cross"`
	Canary string              `json:"canary"`
}

type soft200ResponseJSON struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

// soft200View is the --json shape: snake_case, no body
// or canary material.
type soft200View struct {
	Verdict string `json:"verdict"`
	Rule    string `json:"rule"`
	Reason  string `json:"reason"`
	Soft200 bool   `json:"soft200"`
}

func cmdSoft200Judge(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	asJSON := false
	var files []string
	for _, a := range argv {
		switch a {
		case "--json":
			if asJSON {
				fmt.Fprintln(stderr, soft200JudgeUsage)
				return 2
			}
			asJSON = true
		default:
			if strings.HasPrefix(a, "--") {
				// Never echo the argument: an unknown
				// --flag=value would write the value to
				// stderr/logs.
				fmt.Fprintln(stderr, soft200JudgeUsage)
				return 2
			}
			files = append(files, a)
		}
	}
	if len(files) != 1 {
		fmt.Fprintln(stderr, soft200JudgeUsage)
		return 2
	}
	raw, err := readFileCapped(files[0], 8<<20)
	if err != nil {
		// Generic message only: readFileCapped's error
		// carries the file path, which the sibling
		// commands deliberately never echo to logs
		// (review 2026-12-22).
		fmt.Fprintln(stderr, "ERROR: cannot read input file")
		return 2
	}
	var in soft200InputJSON
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	// Second-decode trailing check: dec.More() is false
	// for a trailing "]"/"}", which was silently accepted
	// before the 2026-12-22 review.
	var extra any
	if err := dec.Decode(&in); err != nil || dec.Decode(&extra) != io.EOF {
		// Fixed message only: decoder errors can quote
		// field names from the file, and recorded bodies
		// (which may carry private data) are never
		// echoed.
		fmt.Fprintln(stderr, "ERROR: invalid responses JSON")
		return 2
	}
	res := soft200.JudgeEnforcement(soft200.Input{
		Owner:  soft200.Response{Status: in.Owner.Status, Body: in.Owner.Body},
		Cross:  soft200.Response{Status: in.Cross.Status, Body: in.Cross.Body},
		Canary: in.Canary,
	})
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		view := soft200View{
			Verdict: string(res.Verdict),
			Rule:    res.Rule,
			Reason:  res.Reason,
			Soft200: res.Soft200,
		}
		if err := enc.Encode(view); err != nil {
			fmt.Fprintf(stderr, "ERROR: %v\n", err)
			return 2
		}
	} else {
		fmt.Fprintf(stdout, "Soft-200 enforcement judge: %s\n", res.Verdict)
		fmt.Fprintf(stdout, "  rule=%s soft200=%v\n", res.Rule, res.Soft200)
		fmt.Fprintf(stdout, "  reason: %s\n", res.Reason)
	}
	switch res.Verdict {
	case soft200.Enforced:
		return 0
	case soft200.Bypassed:
		return 1
	default: // Inconclusive: observation cannot decide.
		return 3
	}
}
