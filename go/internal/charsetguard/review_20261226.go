package charsetguard

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-9 review 2026-12-26: honesty parity with the
// guard packages hardened 2026-12-25 — disguised
// identity/method spellings fold, secret/comma/email
// labels redact, ID-suffix template segments collapse,
// hand-built Detail fields scrub, aggregation is
// origin-scoped.

// foldExtraRune folds mathematical alphanumeric,
// circled/parenthesised, squared and small-cap letters
// to the ASCII letter they render as. Labels/methods/
// segments only, never hosts.
func foldExtraRune(r rune) rune {
	switch {
	case r >= 0x1d400 && r < 0x1d6a4:
		off := (r - 0x1d400) % 52
		if off < 26 {
			return 'A' + off
		}
		return 'a' + off - 26
	case r >= 0x1d7ce && r < 0x1d800:
		return '0' + (r-0x1d7ce)%10
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c
	case r >= 0x1f130 && r <= 0x1f149: // squared capitals
		return 'A' + r - 0x1f130
	case r >= 0xff01 && r <= 0xff5e:
		return r - 0xfee0
	}
	if folded, ok := smallCaps[r]; ok {
		return folded
	}
	return r
}

var smallCaps = map[rune]rune{
	'\u1d00': 'a', '\u0299': 'b', '\u1d04': 'c', '\u1d05': 'd',
	'\u1d07': 'e', '\u0262': 'g', '\u029c': 'h', '\u026a': 'i',
	'\u1d0a': 'j', '\u1d0b': 'k', '\u029f': 'l', '\u1d0d': 'm',
	'\u0274': 'n', '\u1d0f': 'o', '\u1d18': 'p', '\u0280': 'r',
	'\ua731': 's', '\u1d1b': 't', '\u1d1c': 'u', '\u1d20': 'v',
	'\u1d21': 'w', '\u028f': 'y', '\u1d22': 'z', '\u0251': 'a',
	'\u0261': 'g', '\u00b5': 'u', '\u0585': 'o',
	'\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K',
	'\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P',
	'\u0421': 'C', '\u0422': 'T', '\u0425': 'X', '\u0430': 'a',
	'\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
	'\u0445': 'x', '\u0443': 'y', '\u043a': 'k', '\u0456': 'i',
	'\u0455': 's',
}

func foldExtraString(s string) string {
	return strings.Map(foldExtraRune, s)
}

func secretShapeReview(s string) bool {
	s = foldExtraString(s)
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"whsec_", "npm_", "hf_", "pypi-", "xoxe-", "sk-", "sk_live",
		"rk_live", "ghp_", "gho_", "ghu_", "github_pat_", "glpat-",
		"xoxb-", "xoxp-", "-----begin", "password=", "passwd=",
		"token=", "secret=", "api_key=", "apikey=", "access_token=",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	if strings.ContainsAny(s, ",;") {
		return true // forged identity-list separator
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '|' || r == '\t'
	}) {
		if at := strings.Index(field, "@"); at > 0 {
			return true // email-shaped, dotless included
		}
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func redactedHashReview(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

// foldSegmentReview collapses ID-suffix segments
// (usr_41, doc-9, 42.json, -42) and redacts
// secret/email segments; ordinary names survive.
func foldSegmentReview(seg string) string {
	seg = foldExtraString(seg)
	if seg == "" || seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	if secretShapeReview(seg) || len([]rune(seg)) > 128 {
		return "{redacted}"
	}
	base := seg
	if i := strings.LastIndex(base, "."); i > 0 {
		base = base[:i]
	}
	if isAllDigits(base) {
		return "{id}"
	}
	trimmed := strings.TrimLeft(base, "-_")
	if i := strings.LastIndexAny(trimmed, "-_"); i > 0 &&
		isAllDigits(trimmed[i+1:]) {
		return "{id}"
	}
	return models.FoldPathSegment(seg)
}

func scrubTemplateReview(template string) string {
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, seg)
		parts[i] = foldSegmentReview(seg)
	}
	return strings.Join(parts, "/")
}

func scrubShapeReview(shape string) string {
	shape = strings.ToLower(foldExtraString(shape))
	if shape == "" || len(shape) > 80 || secretShapeReview(shape) {
		return "{redacted}"
	}
	for _, r := range shape {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
			strings.ContainsRune(":_>.-+", r)) {
			return "{redacted}"
		}
	}
	return shape
}

func cleanStatusesReview(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, s := range statuses {
		if s < 100 || s > 599 || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) == 64 {
			break
		}
	}
	sort.Ints(out)
	return out
}

// originKeyReview scopes aggregation to one origin; the
// template is path-only, so without it the same path on
// different origins pooled hits and identities. Never
// rendered; host folding is fullwidth-only (a homoglyph
// host is a different origin).
func originKeyReview(raw string) string {
	page, err := url.Parse(raw)
	if err != nil || page.Host == "" {
		return ""
	}
	scheme := strings.ToLower(page.Scheme)
	host := strings.TrimRight(strings.ToLower(strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if r == 0x3002 || r == 0xff0e || r == 0xff61 {
			return '.'
		}
		return r
	}, page.Hostname())), ".")
	port := page.Port()
	if n, err := strconv.Atoi(port); err == nil {
		if (scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
			port = ""
		} else {
			port = strconv.Itoa(n)
		}
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}
