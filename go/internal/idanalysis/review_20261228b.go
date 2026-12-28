package idanalysis

// isSnowflake reports the snowflake shape (2026-12-28
// wave AN): a 17-19 digit integer, the width a
// millisecond timestamp shifted past worker/sequence
// bits produces. Smaller integers are ordinary IDs.
func isSnowflake(id string) bool {
	if len(id) < 17 || len(id) > 19 || id[0] == '0' {
		return false
	}
	for _, r := range id {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
