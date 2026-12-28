package storageguard

import "strings"

// Review 2026-12-28b: frame qualifiers reach the same
// storage. top/parent/frames/opener and indexed frame
// windows (frames[0], window[0], top[0][1]) are Window
// objects, so their localStorage is the origin's
// localStorage. The main patterns are widened to carry
// a numeric index on a path segment and the qualifier
// and shadow name lists gain the frame names; this
// helper strips trailing frame indexes so a path head
// or tail is judged by the window name it indexes.
func review28bStripFrameIndex(path string) string {
	for strings.HasSuffix(path, "]") {
		i := strings.LastIndex(path, "[")
		if i <= 0 {
			return path
		}
		for _, r := range path[i+1 : len(path)-1] {
			if r < '0' || r > '9' {
				return path
			}
		}
		path = path[:i]
	}
	return path
}
