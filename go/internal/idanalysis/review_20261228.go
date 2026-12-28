package idanalysis

import "strings"

// isULID reports the ULID shape (2026-12-28): 26
// Crockford base32 characters (no I/L/O/U), first
// character 0-7 so the 48-bit timestamp fits.
func isULID(id string) bool {
	if len(id) != 26 || id[0] < '0' || id[0] > '7' {
		return false
	}
	for _, r := range strings.ToUpper(id) {
		if !(r >= '0' && r <= '9' ||
			r >= 'A' && r <= 'Z' &&
				r != 'I' && r != 'L' && r != 'O' && r != 'U') {
			return false
		}
	}
	return true
}
