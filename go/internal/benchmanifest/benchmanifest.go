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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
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

func (c Case) key() string {
	return strings.Join([]string{c.Lab, strings.ToUpper(c.Method),
		c.EndpointTemplate, c.ObjectRef, c.Owner, c.Attacker,
		c.AccessType}, "\x00")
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
		return cases[i].key() < cases[j].key()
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
func (m Manifest) Validate() []string {
	var problems []string
	if strings.TrimSpace(m.Version) == "" {
		problems = append(problems, "version is empty")
	}
	if strings.TrimSpace(m.ProtocolHash) == "" {
		problems = append(problems, "protocol_hash is empty: freeze the protocol and record its sha256 before sealing")
	}
	if strings.TrimSpace(m.SealedAt) == "" {
		problems = append(problems, "sealed_at is empty: ground truth must be sealed before either tool runs")
	} else if _, err := time.Parse(time.RFC3339, m.SealedAt); err != nil {
		problems = append(problems, "sealed_at is not RFC3339")
	}
	if h := strings.TrimSpace(m.ProtocolHash); h != "" && !isHex64(h) {
		problems = append(problems, "protocol_hash is not a sha256 hex digest (64 hex chars)")
	}
	if len(m.Cases) == 0 {
		problems = append(problems, "no cases")
	}
	ids := map[string]bool{}
	keys := map[string]string{}
	strata := map[string]int{}
	vuln, safe := 0, 0
	for _, c := range m.Cases {
		if c.ID == "" {
			problems = append(problems, "case with empty id")
			continue
		}
		if ids[c.ID] {
			problems = append(problems, fmt.Sprintf("duplicate case id %q", c.ID))
		}
		ids[c.ID] = true
		if prev, dup := keys[c.key()]; dup {
			problems = append(problems, fmt.Sprintf(
				"cases %q and %q are the same unit of analysis (lab/method/endpoint/object/owner/attacker/access)", prev, c.ID))
		}
		keys[c.key()] = c.ID
		if c.Vulnerable == nil {
			problems = append(problems, fmt.Sprintf("case %q is unlabelled (vulnerable missing)", c.ID))
		} else if *c.Vulnerable {
			vuln++
		} else {
			safe++
		}
		if !AccessTypes[c.AccessType] {
			problems = append(problems, fmt.Sprintf("case %q access_type %q not in read/write/delete/list-leak/function-level", c.ID, c.AccessType))
		}
		if c.Owner == "" || c.Attacker == "" || c.Owner == c.Attacker {
			problems = append(problems, fmt.Sprintf("case %q owner/attacker must be distinct named identities (or unauthenticated)", c.ID))
		}
		if c.Lab == "" || c.Method == "" || c.EndpointTemplate == "" || c.ObjectRef == "" {
			problems = append(problems, fmt.Sprintf("case %q missing lab/method/endpoint_template/object_ref", c.ID))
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
	parts := []string{}
	for _, k := range sortedKeys(byLab) {
		parts = append(parts, fmt.Sprintf("%s=%d", k, byLab[k]))
	}
	access := []string{}
	for _, k := range sortedKeys(byAccess) {
		access = append(access, fmt.Sprintf("%s=%d", k, byAccess[k]))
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
	if probs := m.Validate(); len(probs) > 0 {
		return Score{}, fmt.Errorf("benchmanifest: manifest not valid/sealed: %s", strings.Join(probs, "; "))
	}
	var sc Score
	known := map[string]Case{}
	for _, c := range m.Cases {
		known[c.ID] = c
	}
	for id, label := range verdicts {
		c, ok := known[id]
		if !ok {
			return Score{}, fmt.Errorf("benchmanifest: verdict for unknown case %q", id)
		}
		if c.Vulnerable == nil {
			return Score{}, fmt.Errorf("benchmanifest: case %q is unlabelled; validate/seal first", id)
		}
		norm, ok := NormaliseLabel(label)
		if !ok {
			return Score{}, fmt.Errorf("benchmanifest: unrecognised verdict label %q for case %q", label, id)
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
	if sc.Precision != nil && sc.Recall != nil && *sc.Precision+*sc.Recall > 0 {
		f1 := 2 * *sc.Precision * *sc.Recall / (*sc.Precision + *sc.Recall)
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
// unlabel a case.
func Parse(raw []byte) (Manifest, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("benchmanifest: %w", err)
	}
	if dec.More() {
		return Manifest{}, fmt.Errorf("benchmanifest: trailing data after manifest JSON")
	}
	return m, nil
}

// ScoreAll scores several tools/arms against the same
// sealed manifest (e.g. Autorize default detector,
// Autorize tuned detector, B0LA-HUNT3R oracle) so the
// fairness arms in the protocol are one call, with
// identical ground truth and identical missing-case
// handling for every arm. Tool names are sorted in
// the returned order list for deterministic reports.
func (m Manifest) ScoreAll(arms map[string]map[string]string) (map[string]Score, []string, error) {
	names := make([]string, 0, len(arms))
	for name := range arms {
		if strings.TrimSpace(name) == "" {
			return nil, nil, fmt.Errorf("benchmanifest: arm name is empty")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	out := make(map[string]Score, len(arms))
	for _, name := range names {
		sc, err := m.ScoreExternal(arms[name])
		if err != nil {
			return nil, nil, fmt.Errorf("benchmanifest: arm %q: %w", name, err)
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
// (case ID -> label) strictly: duplicate case IDs are
// refused instead of silently last-wins, trailing data
// is refused, and non-string labels fail.
func ParseVerdicts(raw []byte) (map[string]string, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("benchmanifest verdicts: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("benchmanifest verdicts: want a JSON object of case ID to label")
	}
	out := map[string]string{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("benchmanifest verdicts: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok || key == "" {
			return nil, fmt.Errorf("benchmanifest verdicts: empty case ID")
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("benchmanifest verdicts: duplicate case ID %q", key)
		}
		var label string
		if err := dec.Decode(&label); err != nil {
			return nil, fmt.Errorf("benchmanifest verdicts: case %q: %w", key, err)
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
