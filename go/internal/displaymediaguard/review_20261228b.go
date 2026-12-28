package displaymediaguard

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: aggregation scopes to one origin
// (the same template on two origins pooled hits and
// identities), secret/comma/email identity labels redact
// with a hash suffix so distinct labels stay distinct,
// and Detail scrubs a hand-built Entry at the printing
// boundary. Frame qualifiers are widened in the main
// patterns (top/parent/frames/opener, indexed frames).

func review28bContainsSecret(s string) bool {
	// Fullwidth spellings fold before judging.
	s = strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return r
	}, s)
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "whsec_", "npm_", "hf_",
		"pypi-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-",
		"xoxr-", "xoxs-", "xoxe-", "-----begin", "password=",
		"passwd=", "token=", "secret=", "api_key=", "apikey=",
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

func review28bLabel(label string) string {
	label = normalizeLabel(label)
	if label == "" {
		return ""
	}
	if review28bContainsSecret(label) || len([]rune(label)) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

func review28bMethod(method string) string {
	if review28bContainsSecret(method) {
		return "{redacted}"
	}
	method = normalizeMethod(method)
	if method == "" {
		return ""
	}
	if len(method) > 32 {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

func review28bTemplate(template string) string {
	if i := strings.IndexAny(template, "?#"); i >= 0 {
		template = template[:i]
	}
	parts := strings.Split(template, "/")
	for i, seg := range parts {
		if seg == "" {
			continue
		}
		if j := strings.Index(seg, ";"); j >= 0 {
			seg = seg[:j]
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
				return -1
			}
			return r
		}, seg)
		switch {
		case seg == "":
			parts[i] = ""
		case len([]rune(seg)) > 128 || review28bContainsSecret(seg):
			parts[i] = "{redacted}"
		default:
			parts[i] = models.FoldPathSegment(seg)
		}
	}
	return strings.Join(parts, "/")
}

func review28bShape(shape string) string {
	shape = strings.TrimSpace(shape)
	if shape == "" || len(shape) > 80 || review28bContainsSecret(shape) {
		return "{redacted}"
	}
	for _, r := range shape {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' ||
			strings.ContainsRune(" :_>.-+", r)) {
			return "{redacted}"
		}
	}
	return shape
}

// review28bCleanEntry scrubs every rendered field of a
// possibly hand-built entry.
func review28bCleanEntry(e Entry) Entry {
	e.Method = review28bMethod(e.Method)
	e.Template = review28bTemplate(e.Template)
	if e.Hits < 0 {
		e.Hits = 0
	}
	seen := map[string]bool{}
	ids := []string{}
	for _, id := range e.Identities {
		if cleaned := review28bLabel(id); cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			ids = append(ids, cleaned)
			if len(ids) == 64 {
				break
			}
		}
	}
	e.Identities = ids
	seenStatus := map[int]bool{}
	statuses := []int{}
	for _, s := range e.Statuses {
		if s >= 100 && s <= 599 && !seenStatus[s] {
			seenStatus[s] = true
			statuses = append(statuses, s)
			if len(statuses) == 64 {
				break
			}
		}
	}
	e.Statuses = statuses
	shapes := []string{}
	seenShape := map[string]bool{}
	for _, shape := range e.Shapes {
		shape = review28bShape(shape)
		if seenShape[shape] {
			continue
		}
		seenShape[shape] = true
		shapes = append(shapes, shape)
		if len(shapes) == 64 {
			break
		}
	}
	e.Shapes = shapes
	return e
}

// review28bOriginKey scopes aggregation to one origin;
// never rendered. Case, a trailing dot, fullwidth host
// letters, punycode (review 2026-12-28c) and the
// default port fold.
func review28bOriginKey(page *url.URL) string {
	host := strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if r == 0x3002 || r == 0xff61 {
			return '.'
		}
		return r
	}, page.Hostname())
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	host = review28cDecodePunycodeHosts(host)
	scheme := strings.ToLower(page.Scheme)
	port := strings.TrimLeft(page.Port(), "0")
	if (scheme == "https" && port == "443") ||
		(scheme == "http" && port == "80") {
		port = ""
	}
	return scheme + "|" + host + "|" + port
}
