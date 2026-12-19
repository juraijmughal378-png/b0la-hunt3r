// Package benchmanifest is the Week 6 Autorize
// benchmark preparation layer (2026-12-18): a sealed
// case manifest both tools run against, validation
// that refuses the shapes that quietly ruin benchmarks
// (unlabelled cases, duplicate case keys, ground truth
// edited after the seal, missing strata), and scoring
// of external verdict labels (Autorize's Bypassed! /
// Is enforced! / Is enforced??) against that ground
// truth.
//
// Preparation only: this package runs no tool, sends
// no traffic, and claims no result. The protocol is
// docs/autorize-benchmark-protocol.md; the offline
// similarity-baseline corpus is internal/verdictbench
// and is NOT Autorize.
package benchmanifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Input caps (2026-12-19 hardening). A benchmark arm
// is hundreds of cases, not millions; caps keep a
// wrong file (a HAR dump, a response body) from being
// parsed as a manifest, matching the CLI's 8 MiB file
// cap and autorizeimport's verdict caps.
const (
	maxInputBytes = 8 << 20
	maxCases      = 10000
	maxVerdicts   = 10000
	maxArms       = 128
	maxCaseIDLen  = 128
	maxLabelLen   = 64
	maxFieldLen   = 8192
	maxJSONDepth  = 64
)

// Access types (protocol §1).
var AccessTypes = map[string]bool{
	"read": true, "write": true, "delete": true,
	"list-leak": true, "function-level": true,
}

// Case is one benchmark unit: (lab, method, endpoint
// template, object, owner, attacker, access type).
// Vulnerable is sealed ground truth: reportable
// exploitable-private BOLA/BFLA, authored before
// either tool runs.
type Case struct {
	ID               string `json:"id"`
	Lab              string `json:"lab"`
	Method           string `json:"method"`
	EndpointTemplate string `json:"endpoint_template"`
	ObjectRef        string `json:"object_ref"` // canary/object label, never a secret
	Owner            string `json:"owner"`
	Attacker         string `json:"attacker"` // identity label or "unauthenticated"
	AccessType       string `json:"access_type"`
	Vulnerable       *bool  `json:"vulnerable"` // nil = unlabelled, refused
	Note             string `json:"note,omitempty"`
}

// key identifies the unit of analysis. Lab, identity
// labels and access type are labels, so they fold
// case/whitespace ("Alice" vs "alice" is the same
// owner, not a second unit); endpoint template and
// object ref stay case-sensitive, as URL paths and
// object IDs are.
func (c Case) key() string {
	fold := func(s string) string {
		return strings.ToLower(strings.TrimSpace(s))
	}
	return strings.Join([]string{fold(c.Lab),
		strings.ToUpper(strings.TrimSpace(c.Method)),
		strings.TrimSpace(c.EndpointTemplate),
		strings.TrimSpace(c.ObjectRef),
		fold(c.Owner), fold(c.Attacker), fold(c.AccessType)}, "\x00")
}

// foldID is the ambiguity fold for case IDs: exports
// and spreadsheets fold case and surrounding space,
// so IDs differing only by those are one ID.
func foldID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// Manifest is the sealed benchmark case set.
type Manifest struct {
	Version      string `json:"version"`
	Protocol     string `json:"protocol"`      // path/identifier of frozen protocol
	ProtocolHash string `json:"protocol_hash"` // sha256 of the protocol file
	LabVersions  string `json:"lab_versions"`  // frozen lab images/versions
	ToolVersions string `json:"tool_versions"` // frozen tool versions/commits
	SealedAt     string `json:"sealed_at"`     // RFC3339, before any run
	Cases        []Case `json:"cases"`
}

// SealHash is the deterministic hash of the manifest's
// ground-truth-bearing content. Any post-seal edit to
// a case or label changes it, which is the point:
// record it before running either tool and compare
// after.
func (m Manifest) SealHash() string {
	cases := append([]Case(nil), m.Cases...)
	sort.Slice(cases, func(i, j int) bool {
		if cases[i].ID != cases[j].ID {
			return cases[i].ID < cases[j].ID
		}
		if cases[i].key() != cases[j].key() {
			return cases[i].key() < cases[j].key()
		}
		// Full-content tie-break: even duplicate-ID
		// cases canonicalise, so the seal is a function
		// of the case multiset, never of input order.
		rawI, _ := json.Marshal(cases[i])
		rawJ, _ := json.Marshal(cases[j])
		return bytes.Compare(rawI, rawJ) < 0
	})
	sealed := m
	sealed.Cases = cases
	raw, _ := json.Marshal(sealed)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Validate refuses manifests that would produce a
// dishonest benchmark. It returns every problem, not
// just the first, so sealing is one fix pass.
// Problems name cases by index and never echo field
// values: a token pasted into the wrong field must
// not come back out in a log.
func (m Manifest) Validate() []string {
	var problems []string
	if strings.TrimSpace(m.Version) == "" {
		problems = append(problems, "version is empty")
	}
	if m.ProtocolHash == "" {
		problems = append(problems, "protocol_hash is empty: freeze the protocol and record its sha256 before sealing")
	} else if !isHex64(m.ProtocolHash) {
		// No trimming: a padded hash is not the digest
		// that was recorded, and sealing it as-is would
		// bake the padding into the seal.
		problems = append(problems, "protocol_hash is not a sha256 hex digest (64 hex chars)")
	}
	if strings.TrimSpace(m.SealedAt) == "" {
		problems = append(problems, "sealed_at is empty: ground truth must be sealed before either tool runs")
	} else if _, err := time.Parse(time.RFC3339, m.SealedAt); err != nil {
		problems = append(problems, "sealed_at is not RFC3339")
	}
	for _, f := range []string{m.Version, m.Protocol, m.ProtocolHash,
		m.LabVersions, m.ToolVersions, m.SealedAt} {
		if len(f) > maxFieldLen {
			problems = append(problems, "manifest field exceeds length cap")
			break
		}
	}
	if len(m.Cases) == 0 {
		problems = append(problems, "no cases")
	}
	if len(m.Cases) > maxCases {
		problems = append(problems, fmt.Sprintf(
			"too many cases (%d > %d cap)", len(m.Cases), maxCases))
	}
	ids := map[string]bool{}
	seenKeys := map[string]int{}
	strata := map[string]int{}
	vuln, safe := 0, 0
	for i, c := range m.Cases {
		at := fmt.Sprintf("case #%d", i)
		if strings.TrimSpace(c.ID) == "" {
			problems = append(problems, at+" has empty id")
		} else {
			if len(c.ID) > maxCaseIDLen || hasControl(c.ID) ||
				strings.ContainsFunc(c.ID, unicode.IsSpace) {
				problems = append(problems, at+
					" id exceeds length cap or contains whitespace/control characters")
			}
			if ids[foldID(c.ID)] {
				problems = append(problems, at+
					" duplicate case id (exact or differing only by case/whitespace)")
			}
			ids[foldID(c.ID)] = true
		}
		if _, dup := seenKeys[c.key()]; dup {
			problems = append(problems, at+
				" is the same unit of analysis as an earlier case (lab/method/endpoint/object/owner/attacker/access)")
		}
		seenKeys[c.key()] = i
		if c.Vulnerable == nil {
			problems = append(problems, at+" is unlabelled (vulnerable missing)")
		} else if *c.Vulnerable {
			vuln++
		} else {
			safe++
		}
		if !AccessTypes[c.AccessType] {
			problems = append(problems, at+
				" access_type not in read/write/delete/list-leak/function-level")
		}
		if strings.TrimSpace(c.Owner) == "" ||
			strings.TrimSpace(c.Attacker) == "" ||
			foldID(c.Owner) == foldID(c.Attacker) {
			problems = append(problems, at+
				" owner/attacker must be distinct named identities (or unauthenticated)")
		}
		if strings.TrimSpace(c.Lab) == "" ||
			strings.TrimSpace(c.Method) == "" ||
			strings.TrimSpace(c.EndpointTemplate) == "" ||
			strings.TrimSpace(c.ObjectRef) == "" {
			problems = append(problems, at+
				" missing lab/method/endpoint_template/object_ref")
		}
		for _, f := range []string{c.Lab, c.Method, c.EndpointTemplate,
			c.ObjectRef, c.Owner, c.Attacker, c.AccessType, c.Note} {
			if len(f) > maxFieldLen {
				problems = append(problems, at+" field exceeds length cap")
				break
			}
			if hasControl(f) {
				problems = append(problems, at+
					" field contains control characters")
				break
			}
		}
		strata[c.AccessType]++
	}
	if len(m.Cases) >= 10 && !strings.HasPrefix(m.Version, "corpus-skeleton") {
		for _, access := range []string{"read", "write", "delete", "list-leak", "function-level"} {
			if strata[access] == 0 {
				problems = append(problems, fmt.Sprintf(
					"stratum %q has no cases: a benchmark without it cannot claim that surface", access))
			}
		}
	}
	if len(m.Cases) > 0 && (vuln == 0 || safe == 0) {
		problems = append(problems, fmt.Sprintf(
			"ground truth is one-sided (%d vulnerable, %d not): precision/recall would be meaningless", vuln, safe))
	}
	sort.Strings(problems)
	return problems
}

// Coverage summarises strata for the readiness report.
func (m Manifest) Coverage() string {
	byAccess := map[string]int{}
	byLab := map[string]int{}
	vuln := 0
	for _, c := range m.Cases {
		byAccess[c.AccessType]++
		byLab[c.Lab]++
		if c.Vulnerable != nil && *c.Vulnerable {
			vuln++
		}
	}
	// Coverage is a one-line report: strip control
	// characters (line injection) and cap key length,
	// since it can be called on an unvalidated manifest.
	sanitise := func(s string) string {
		r := []rune(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return '?'
			}
			return r
		}, s))
		if len(r) > 64 {
			r = r[:64]
		}
		return string(r)
	}
	parts := []string{}
	for _, k := range sortedKeys(byLab) {
		parts = append(parts, fmt.Sprintf("%s=%d", sanitise(k), byLab[k]))
	}
	access := []string{}
	for _, k := range sortedKeys(byAccess) {
		access = append(access, fmt.Sprintf("%s=%d", sanitise(k), byAccess[k]))
	}
	return fmt.Sprintf("%d case(s), %d vulnerable / %d not; labs [%s]; access [%s]",
		len(m.Cases), vuln, len(m.Cases)-vuln,
		strings.Join(parts, " "), strings.Join(access, " "))
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// External verdict labels, normalised. Autorize prints
// "Bypassed!", "Is enforced!" and "Is enforced??";
// B0LA-HUNT3R prints CONFIRMED / NOT_CONFIRMED /
// INCONCLUSIVE. Both map onto positive / negative /
// indeterminate, with indeterminate never silently
// counted as either.
func NormaliseLabel(label string) (string, bool) {
	if len(label) > maxLabelLen {
		return "", false
	}
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "bypassed!", "bypassed", "confirmed", "positive", "flagged":
		return "positive", true
	case "is enforced!", "enforced", "not_confirmed", "not confirmed", "negative", "clean":
		return "negative", true
	case "is enforced??", "enforced??", "inconclusive", "indeterminate", "uncertain":
		return "indeterminate", true
	}
	return "", false
}

// Score is one tool's confusion matrix against sealed
// ground truth. Indeterminate is its own bucket;
// Flags counts positives + indeterminates (triage
// cost), matching the protocol's primary analysis.
type Score struct {
	TP, FP, FN, TN, Indeterminate, Missing int
	Precision, Recall, F1                  *float64
	// Flags = positives + indeterminates (triage cost);
	// FlagsPerTP is flags per true positive, the
	// protocol's operator-cost metric.
	Flags      int
	FlagsPerTP *float64
}

// ScoreExternal scores verdicts (case ID -> label)
// against the manifest. Unknown case IDs and
// unrecognised labels are errors, not silent drops;
// cases with no verdict count as Missing and, when
// vulnerable, as FN (a tool that never judged the
// case did not find it).
func (m Manifest) ScoreExternal(verdicts map[string]string) (Score, error) {
	if len(verdicts) > maxVerdicts {
		return Score{}, fmt.Errorf(
			"benchmanifest: too many verdicts (%d > %d cap)", len(verdicts), maxVerdicts)
	}
	if probs := m.Validate(); len(probs) > 0 {
		return Score{}, fmt.Errorf("benchmanifest: manifest not valid/sealed: %s", strings.Join(probs, "; "))
	}
	var sc Score
	known := map[string]Case{}
	for _, c := range m.Cases {
		known[c.ID] = c
	}
	// Errors never echo the verdict key or label: either
	// could be a token pasted into the wrong column.
	for id, label := range verdicts {
		c, ok := known[id]
		if !ok {
			return Score{}, fmt.Errorf("benchmanifest: verdict for unknown case id")
		}
		if c.Vulnerable == nil {
			return Score{}, fmt.Errorf("benchmanifest: a case is unlabelled; validate/seal first")
		}
		norm, ok := NormaliseLabel(label)
		if !ok {
			return Score{}, fmt.Errorf("benchmanifest: unrecognised verdict label")
		}
		switch {
		case norm == "indeterminate":
			sc.Indeterminate++
			if *c.Vulnerable {
				sc.FN++
			}
		case norm == "positive" && *c.Vulnerable:
			sc.TP++
		case norm == "positive":
			sc.FP++
		case *c.Vulnerable:
			sc.FN++
		default:
			sc.TN++
		}
	}
	for _, c := range m.Cases {
		if _, ok := verdicts[c.ID]; !ok {
			sc.Missing++
			if c.Vulnerable != nil && *c.Vulnerable {
				sc.FN++
			}
		}
	}
	sc.Flags = sc.TP + sc.FP + sc.Indeterminate
	sc.FlagsPerTP = ratio(sc.Flags, sc.TP)
	sc.Precision = ratio(sc.TP, sc.TP+sc.FP)
	vuln := 0
	for _, c := range m.Cases {
		if c.Vulnerable != nil && *c.Vulnerable {
			vuln++
		}
	}
	sc.Recall = ratio(sc.TP, vuln)
	if sc.Precision != nil && sc.Recall != nil {
		// Precision=recall=0 (positive claims, all
		// wrong) is F1=0, not n/a: the worst score must
		// not hide behind an undefined ratio. F1 stays
		// nil only when precision itself is undefined
		// (no positive claims at all).
		f1 := 0.0
		if *sc.Precision+*sc.Recall > 0 {
			f1 = 2 * *sc.Precision * *sc.Recall / (*sc.Precision + *sc.Recall)
		}
		sc.F1 = &f1
	}
	return sc, nil
}

func ratio(num, den int) *float64 {
	if den == 0 {
		return nil
	}
	r := float64(num) / float64(den)
	return &r
}

// Parse decodes a manifest file's JSON, rejecting
// unknown fields so a typo'd label key cannot silently
// unlabel a case, and duplicate keys (exact or
// case-folded) so a repeated "vulnerable" key cannot
// silently flip sealed ground truth — Go's decoder is
// last-wins and matches field names case-insensitively.
func Parse(raw []byte) (Manifest, error) {
	if len(raw) > maxInputBytes {
		return Manifest{}, fmt.Errorf(
			"benchmanifest: input exceeds %d byte cap", maxInputBytes)
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		return Manifest{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			// The decoder echoes the field name; a token
			// pasted as a key must not come back out.
			return Manifest{}, fmt.Errorf("benchmanifest: unknown field in manifest JSON")
		}
		return Manifest{}, fmt.Errorf("benchmanifest: %w", err)
	}
	if dec.More() {
		return Manifest{}, fmt.Errorf("benchmanifest: trailing data after manifest JSON")
	}
	return m, nil
}

// rejectDuplicateKeys scans the JSON token stream and
// refuses any object with a repeated key, folding key
// case (the struct decoder would map "Vulnerable" and
// "vulnerable" onto the same field). Depth is capped
// so hostile nesting cannot exhaust the stack. Keys
// are never echoed in errors.
func rejectDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := scanValue(dec, 0); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("benchmanifest: trailing data after manifest JSON")
	}
	return nil
}

func scanValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return fmt.Errorf("benchmanifest: JSON nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("benchmanifest: %w", err)
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil // scalar
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("benchmanifest: %w", err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("benchmanifest: malformed JSON object")
			}
			if seen[strings.ToLower(key)] {
				return fmt.Errorf("benchmanifest: duplicate key in manifest JSON")
			}
			seen[strings.ToLower(key)] = true
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // closing }
		if err != nil {
			return fmt.Errorf("benchmanifest: %w", err)
		}
		return nil
	case '[':
		for dec.More() {
			if err := scanValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err := dec.Token() // closing ]
		if err != nil {
			return fmt.Errorf("benchmanifest: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("benchmanifest: malformed JSON")
	}
}

// ScoreAll scores several tools/arms against the same
// sealed manifest (e.g. Autorize default detector,
// Autorize tuned detector, B0LA-HUNT3R oracle) so the
// fairness arms in the protocol are one call, with
// identical ground truth and identical missing-case
// handling for every arm. Tool names are sorted in
// the returned order list for deterministic reports.
func (m Manifest) ScoreAll(arms map[string]map[string]string) (map[string]Score, []string, error) {
	if len(arms) > maxArms {
		return nil, nil, fmt.Errorf(
			"benchmanifest: too many arms (%d > %d cap)", len(arms), maxArms)
	}
	names := make([]string, 0, len(arms))
	for name := range arms {
		if strings.TrimSpace(name) == "" || len(name) > maxCaseIDLen ||
			hasControl(name) {
			return nil, nil, fmt.Errorf("benchmanifest: arm name is empty or invalid")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	out := make(map[string]Score, len(arms))
	for _, name := range names {
		sc, err := m.ScoreExternal(arms[name])
		if err != nil {
			// Arm name not echoed: it is operator input
			// and could carry a pasted token.
			return nil, nil, fmt.Errorf("benchmanifest: an arm failed scoring: %w", err)
		}
		out[name] = sc
	}
	return out, names, nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

// ParseVerdicts parses an arm verdict file
// (case ID -> label) strictly: duplicate case IDs
// (exact, or differing only by case/whitespace) are
// refused instead of silently last-wins, trailing data
// is refused, and non-string labels fail. Errors never
// echo case IDs or labels.
func ParseVerdicts(raw []byte) (map[string]string, error) {
	if len(raw) > maxInputBytes {
		return nil, fmt.Errorf(
			"benchmanifest verdicts: input exceeds %d byte cap", maxInputBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("benchmanifest verdicts: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("benchmanifest verdicts: want a JSON object of case ID to label")
	}
	out := map[string]string{}
	seen := map[string]bool{}
	for dec.More() {
		if len(out) >= maxVerdicts {
			return nil, fmt.Errorf(
				"benchmanifest verdicts: too many verdicts (%d cap)", maxVerdicts)
		}
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("benchmanifest verdicts: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok || strings.TrimSpace(key) == "" || len(key) > maxCaseIDLen ||
			hasControl(key) || strings.ContainsFunc(key, unicode.IsSpace) {
			return nil, fmt.Errorf("benchmanifest verdicts: invalid case ID")
		}
		if seen[foldID(key)] {
			return nil, fmt.Errorf("benchmanifest verdicts: duplicate case ID")
		}
		seen[foldID(key)] = true
		var label string
		if err := dec.Decode(&label); err != nil {
			return nil, fmt.Errorf("benchmanifest verdicts: %w", err)
		}
		if len(label) > maxLabelLen {
			return nil, fmt.Errorf("benchmanifest verdicts: label exceeds length cap")
		}
		out[key] = label
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("benchmanifest verdicts: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("benchmanifest verdicts: trailing data")
	}
	return out, nil
}
