package protocolhandlerguard

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// knownShapes are the only shape strings scan emits; a
// hand-built shape outside the set is a value, not a
// category, and never prints.
var knownShapes = map[string]bool{
	"registerProtocolHandler":                true,
	"unregisterProtocolHandler":              true,
	"registerProtocolHandler:builtin-scheme": true,
}

func displayShapes(shapes []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, shape := range shapes {
		if knownShapes[shape] && !seen[shape] {
			seen[shape] = true
			out = append(out, shape)
		}
	}
	if len(out) == 0 {
		return []string{"{redacted}"}
	}
	return out
}

func displayIdentities(identities []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, identity := range identities {
		label := normalizeLabel(identity)
		if label == "" {
			continue
		}
		if secretShaped(label) {
			sum := sha256.Sum256([]byte(label))
			label = "{redacted}~" + hex.EncodeToString(sum[:4])
		}
		if !seen[label] {
			seen[label] = true
			out = append(out, label)
		}
	}
	return out
}

func secretShaped(label string) bool {
	if strings.ContainsAny(label, "@=:") {
		return true
	}
	lower := strings.ToLower(label)
	for _, prefix := range []string{
		"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
		"ghs_", "ghr_", "github_pat_", "whsec_", "npm_",
		"hf_", "glpat-", "pypi-", "dop_v1_", "shpat_",
		"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe-",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	return models.IsTokenPathSegment(label)
}

// displayTemplate re-templates a hand-built template so
// secret-shaped host labels and path segments fold the
// way Analyze folds recorded ones.
func displayTemplate(template string) string {
	template = strings.TrimSpace(template)
	if template == "" {
		return "/"
	}
	if strings.Contains(template, "://") {
		// templateOf keeps the path only; the origin
		// (and any secret label in it) never prints.
		return templateOf(template)
	}
	parts := []string{}
	for _, seg := range strings.Split(template, "/") {
		if seg == "" {
			continue
		}
		if secretShaped(seg) || isIDShaped(seg) {
			parts = append(parts, "{redacted}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(parts, "/")
}

func dedupeStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, status := range statuses {
		if !seen[status] {
			seen[status] = true
			out = append(out, status)
		}
	}
	return out
}
