package differ

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// Learned-variance profiles (2026-12-26, Week 5
// FP-killer pull-forward; research: stability-check
// diffing — send repeated identical requests to learn
// an endpoint's natural variance before judging a
// cross-identity pair).
//
// LearnVariance takes baseline bodies recorded from the
// SAME identity on the SAME endpoint and learns which
// JSON leaf paths vary on their own (timestamps, request
// IDs, rotating tokens). Equivalent then judges a pair:
// differences confined to learned-volatile paths are
// noise; any other difference is real.
//
// Safety rails, non-negotiable:
//   - A path whose values look private (canary marker,
//     email-shaped, or a private-content key name:
//     owner/email/name/balance/permission/role/…)
//     is NEVER learned volatile, even if it varies —
//     personalised content is identity proof, not noise.
//     Such paths are reported in RefusedPaths.
//   - This is triage only. Equivalence here never
//     confirms or refutes a finding; the deterministic
//     oracle decides. A volatile path learned from a
//     poisoned baseline (samples that already contain
//     another identity's data) can hide a difference —
//     baselines must be same-identity recordings.

const (
	maxVarianceSamples = 50
	maxVariancePaths   = 10000
)

// VarianceProfile is the learned baseline variance.
type VarianceProfile struct {
	Samples       int      `json:"samples"`
	VolatilePaths []string `json:"volatile_paths"`
	RefusedPaths  []string `json:"refused_paths"`
	StablePaths   int      `json:"stable_paths"`
	Notice        string   `json:"notice"`
}

const varianceNotice = "triage only: learned-variance equivalence never confirms or refutes a finding; the deterministic oracle decides"

// LearnVariance learns volatile leaf paths from at
// least three same-identity baseline JSON bodies.
func LearnVariance(bodies []string) (VarianceProfile, error) {
	if len(bodies) < 3 {
		return VarianceProfile{}, fmt.Errorf("differ: variance learning needs at least 3 baseline samples, got %d", len(bodies))
	}
	if len(bodies) > maxVarianceSamples {
		return VarianceProfile{}, fmt.Errorf("differ: %d baseline samples exceeds the %d bound", len(bodies), maxVarianceSamples)
	}
	seen := map[string]map[string]bool{} // path -> value set
	for i, body := range bodies {
		flat, err := flattenJSON(body)
		if err != nil {
			return VarianceProfile{}, fmt.Errorf("differ: baseline sample %d: %w", i, err)
		}
		for path, val := range flat {
			if seen[path] == nil {
				seen[path] = map[string]bool{}
			}
			seen[path][val] = true
		}
		if len(seen) > maxVariancePaths {
			return VarianceProfile{}, fmt.Errorf("differ: baseline exceeds the %d path bound", maxVariancePaths)
		}
	}
	prof := VarianceProfile{Samples: len(bodies), Notice: varianceNotice}
	for path, vals := range seen {
		if len(vals) < 2 {
			prof.StablePaths++
			continue
		}
		if varianceRefused(path, vals) {
			prof.RefusedPaths = append(prof.RefusedPaths, path)
			continue
		}
		prof.VolatilePaths = append(prof.VolatilePaths, path)
	}
	sort.Strings(prof.VolatilePaths)
	sort.Strings(prof.RefusedPaths)
	if prof.VolatilePaths == nil {
		prof.VolatilePaths = []string{}
	}
	if prof.RefusedPaths == nil {
		prof.RefusedPaths = []string{}
	}
	return prof, nil
}

// Equivalent reports whether two bodies differ only on
// learned-volatile paths, and lists the differing
// non-volatile paths (empty when equivalent).
func (p VarianceProfile) Equivalent(a, b string) (bool, []string, error) {
	fa, err := flattenJSON(a)
	if err != nil {
		return false, nil, err
	}
	fb, err := flattenJSON(b)
	if err != nil {
		return false, nil, err
	}
	volatile := map[string]bool{}
	for _, path := range p.VolatilePaths {
		// A hand-built profile must not mask private
		// content LearnVariance would have refused.
		if varianceRefused(path, map[string]bool{
			fa[path]: true, fb[path]: true,
		}) {
			continue
		}
		volatile[path] = true
	}
	var diffs []string
	for path, va := range fa {
		if vb, ok := fb[path]; !ok || vb != va {
			if !volatile[path] {
				diffs = append(diffs, path)
			}
		}
	}
	for path := range fb {
		if _, ok := fa[path]; !ok && !volatile[path] {
			diffs = append(diffs, path)
		}
	}
	sort.Strings(diffs)
	return len(diffs) == 0, diffs, nil
}

// flattenJSON maps leaf paths to canonical scalar
// spellings. Array elements share a [] path segment so
// ordering/length noise is learned per field, and the
// value set captures every element seen.
func flattenJSON(body string) (map[string]string, error) {
	var v any
	dec := json.NewDecoder(strings.NewReader(body))
	// Numbers keep their literal (2026-12-28): float64
	// decoding merged distinct integers above 2^53, so a
	// one-unit balance change read as no difference.
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("not valid JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("not valid JSON")
	}
	out := map[string]string{}
	var walk func(path string, val any, depth int)
	walk = func(path string, val any, depth int) {
		if depth > 64 {
			out[path] = "<deep>"
			return
		}
		switch t := val.(type) {
		case map[string]any:
			if len(t) == 0 {
				out[path] = "{}"
			}
			for k, child := range t {
				walk(path+"/"+escapeVarianceKey(k), child, depth+1)
			}
		case []any:
			if len(t) == 0 {
				out[path] = "[]"
			}
			// Record the length (2026-12-28): elements
			// share one [] path and repeat values are
			// suppressed there, so without a length leaf
			// [1,1] vs [1] and [{"x":1},{"y":2}] vs
			// [{"x":1,"y":2}] flattened identically. A
			// length that varies across baselines is
			// learned volatile like any other leaf;
			// nested arrays sharing a path keep every
			// length, in order.
			lenPath := path + "#len"
			if prev, ok := out[lenPath]; ok {
				out[lenPath] = prev + "\x00" + strconv.Itoa(len(t))
			} else {
				out[lenPath] = strconv.Itoa(len(t))
			}
			for _, child := range t {
				walk(path+"[]", child, depth+1)
			}
		default:
			var raw []byte
			if num, ok := t.(json.Number); ok {
				// Canonical by value (1, 1.0, 1e2 merge)
				// without float rounding.
				raw = []byte(normalizeNumber(num).String())
			} else {
				raw, _ = json.Marshal(t)
			}
			// Array leaves share a path: keep every value.
			if prev, ok := out[path]; ok && prev != string(raw) {
				out[path] = prev + "\x00" + string(raw)
			} else {
				out[path] = string(raw)
			}
		}
	}
	walk("", v, 0)
	return out, nil
}

// escapeVarianceKey escapes the path metacharacters in one
// object key (2026-12-28): unescaped, a literal "a/b" key
// collided with nested a.b and "a[]" with an array element,
// so structurally different bodies flattened identically.
// Ordinary keys are unchanged, so learned paths keep their
// spelling.
var varianceKeyEscaper = strings.NewReplacer(
	"~", "~0", "/", "~1", "[", "~2", "]", "~3", "#", "~4")

func escapeVarianceKey(key string) string {
	return varianceKeyEscaper.Replace(key)
}

var privateKeyHints = []string{
	"owner", "email", "name", "balance", "permission",
	"role", "admin", "password", "secret", "token_owner",
	"user_id", "account", "private", "canary", "marker",
	"salary", "ssn", "phone", "address",
	"user", "uid", "greeting", "display", "tenant",
	"customer", "member", "profile", "identity",
	"principal", "subject", "actor", "creator",
	// Content fields (review 2026-12-27): learning
	// title/body as volatile erases identity proof.
	"title", "body", "content", "note", "description",
	"message", "text", "comment", "bio", "summary",
	"author", "assignee", "recipient", "sender",
	// Private identity/financial/health/location and
	// credential fields (2026-12-30): memo is note's
	// synonym, and a varying dob/income/iban/passport/
	// diagnosis/latitude baseline must not teach the
	// profile to call a foreign value equivalent.
	"memo", "dob", "birth", "income", "iban",
	"passport", "diagnosis", "medical", "health",
	"prescription", "insurance", "latitude",
	"longitude", "coordinate", "location", "bank",
	"hidden", "credential", "pin", "otp",
	"recovery", "vault", "signature", "fingerprint",
}

func varianceRefused(path string, vals map[string]bool) bool {
	lower := strings.ToLower(path)
	for _, hint := range privateKeyHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	for val := range vals {
		lowerVal := strings.ToLower(val)
		if strings.Contains(lowerVal, "b0la-canary-") ||
			strings.Contains(lowerVal, "b0la_canary_") || emailShaped(val) {
			return true
		}
	}
	return false
}

func emailShaped(s string) bool {
	s = strings.Trim(s, `"`)
	at := strings.Index(s, "@")
	return at > 0 && strings.Contains(s[at:], ".") && !strings.Contains(s, " ")
}
