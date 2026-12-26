package storageguard

import "strings"

// Review 2026-12-26: ID-suffix template segments fold.
func reviewIDSegment(seg string) (string, bool) {
	base, ext := seg, ""
	if i := strings.LastIndex(seg, "."); i > 0 {
		base, ext = seg[:i], seg[i:]
	}
	if isAllDigits(base) {
		return "{id}" + ext, true
	}
	for _, sep := range []string{"_", "-"} {
		if i := strings.LastIndex(base, sep); i >= 0 && isAllDigits(base[i+1:]) {
			return "{id}" + ext, true
		}
	}
	return "", false
}
