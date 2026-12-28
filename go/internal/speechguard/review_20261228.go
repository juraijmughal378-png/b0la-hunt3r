package speechguard

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: secret/identity/template hygiene
// at parity with the sibling guards. Identity labels,
// methods and template segments carrying a secret,
// email, credential-pair or ID-suffix shape redact or
// fold instead of printing, and a hand-built Detail
// gets the same scrubbing plus duplicate/implausible
// field cleanup and no claim for an unknown verdict.

func review28ContainsSecret(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_",
		"pypi-", "xoxe-", "ghp_", "gho_", "ghu_", "ghs_",
		"ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
		"xoxa-", "xoxr-", "xoxs-", "-----begin", "password=",
		"passwd=", "token=", "secret=", "api_key=", "apikey=",
		"access_token=", "auth=", "session=",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if strings.ContainsAny(s, ",;@") {
		return true
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\\|,;`, r)
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func review28RedactedHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

// review28Label normalises an identity label and
// redacts secret/email/comma/over-long shapes (hash
// suffix keeps distinct redacted labels distinct).
func review28Label(label string) string {
	label = normalizeLabel(label)
	if label == "" {
		return ""
	}
	if review28ContainsSecret(label) || len([]rune(label)) > 64 {
		return review28RedactedHash(label)
	}
	return label
}

// review28Method normalises a method; secret/over-long/
// non-method shapes redact whole.
func review28Method(method string) string {
	if review28ContainsSecret(method) {
		return "{redacted}"
	}
	method = normalizeMethod(method)
	if len(method) > 32 || models.IsTokenPathSegment(method) {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

// review28Segment folds one template segment: secret/
// email segments redact, ID-suffix segments (usr_41,
// doc-9, 42.json) fold to {id}.
func review28Segment(seg string) string {
	if seg == "" || seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	if len([]rune(seg)) > 128 || review28ContainsSecret(seg) {
		return "{redacted}"
	}
	base, ext := seg, ""
	if i := strings.LastIndex(seg, "."); i > 0 {
		base, ext = seg[:i], seg[i:]
	}
	isDigits := func(s string) bool {
		if s == "" {
			return false
		}
		for _, r := range s {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	if isDigits(base) {
		return "{id}" + ext
	}
	for _, sep := range []string{"_", "-"} {
		if i := strings.LastIndex(base, sep); i > 0 &&
			isDigits(base[i+1:]) {
			return "{id}" + ext
		}
	}
	return models.FoldPathSegment(seg)
}

func review28ScrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		if seg != "" {
			parts[i] = review28Segment(seg)
		}
	}
	return strings.Join(parts, "/")
}

func review28ScrubShape(shape string) string {
	shape = strings.TrimSpace(shape)
	if shape == "" || len(shape) > 80 || review28ContainsSecret(shape) {
		return "{redacted}"
	}
	for _, r := range shape {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' ||
			strings.ContainsRune(" :_>.-", r)) {
			return "{redacted}"
		}
	}
	return shape
}

func review28Dedupe(in []string, scrub func(string) string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range in {
		v = scrub(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func review28CleanStatuses(in []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, v := range in {
		if v < 100 || v > 599 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}
