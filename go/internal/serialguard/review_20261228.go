package serialguard

// Wave-O review (2026-12-28): a destructuring pattern
// glued to its declaration keyword (const{serial}=navigator,
// const[port]=...) is the same alias; boundaryBefore alone
// rejects it because the pattern starts right after an
// identifier character.
func destructureBoundary(code string, i int) bool {
	if boundaryBefore(code, i) {
		return true
	}
	for _, kw := range []string{"const", "let", "var"} {
		if i >= len(kw) && code[i-len(kw):i] == kw &&
			(i == len(kw) || !isIdentByte(code[i-len(kw)-1])) {
			return true
		}
	}
	return false
}
