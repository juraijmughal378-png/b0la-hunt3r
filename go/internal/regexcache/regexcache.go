// Package regexcache memoises compiled regular
// expressions for the dynamic patterns the guard
// modules build per identifier name (wave3 lane D,
// 2026-12-31).
//
// Why: the signals roll-up runs ~160 analyzers over the
// same recordings. The alias/shadow passes in the guard
// modules compile a fresh regexp for every identifier
// they meet — `\b<name>\s*=`, `\b<name>\b`, and so on —
// and the same names (eval aliases, window/document
// aliases, shadowed roots) recur in exchange after
// exchange. regexp compilation is by far the most
// expensive step in those passes, so the same pattern
// was being compiled thousands of times per roll-up.
// A *regexp.Regexp is safe for concurrent use, so one
// compiled copy can serve every goroutine.
//
// Bounds, so a hostile recording cannot turn the cache
// into a memory sink or a secret store:
//
//   - At most MaxEntries patterns are retained. Beyond
//     the cap, patterns are compiled and returned but
//     not stored, so distinct-name variety cannot grow
//     memory without limit. The slot is reserved
//     atomically before storing (the models.MemoStore
//     discipline), so the cap is hard under concurrency,
//     not just per-goroutine.
//   - Patterns longer than MaxPatternLen are never
//     stored: a repeatable identifier pattern is short,
//     and a count cap alone is not a byte bound.
//   - A pattern carrying a secret-shaped run (a long
//     hex/base64url token, a JWT shape, an email) is
//     never stored. Identifier names come from recorded
//     bodies; retaining a token-shaped name verbatim for
//     the process lifetime would defeat the redaction
//     boundary the rest of the tool maintains. Such
//     patterns compile fresh every time, exactly as
//     before this package existed.
//   - The stored key is cloned, so a pattern built as a
//     substring of a recorded body cannot pin the whole
//     body string for the process lifetime.
//
// Compile errors are never cached: an invalid pattern
// fails the same way on every call, and caching the
// failure would retain the offending pattern for no
// benefit.
package regexcache

import (
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// MaxEntries bounds the number of retained compiled
// patterns. The guard vocabulary is small (a handful of
// pattern templates per identifier), so this is far
// above the working set while keeping worst-case
// retention to a few megabytes of compiled programs.
const MaxEntries = 8192

// MaxPatternLen bounds one retained pattern. Identifier
// patterns are well under this; anything longer is
// compiled fresh and never stored.
const MaxPatternLen = 512

var (
	cache     sync.Map // string -> *regexp.Regexp
	cacheSize atomic.Int64
)

// cacheable reports whether pattern may be retained:
// short enough to bound cache bytes, and carrying no
// secret-shaped run. The check runs over the pattern's
// alphanumeric runs because a token-shaped identifier
// rides inside pattern syntax (`\b<name>\s*=`), where a
// whole-string shape check would miss it.
func cacheable(pattern string) bool {
	if len(pattern) > MaxPatternLen {
		return false
	}
	start := -1
	for i := 0; i <= len(pattern); i++ {
		var c byte
		if i < len(pattern) {
			c = pattern[i]
		}
		alnum := c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
			c >= 'A' && c <= 'Z' || c == '_' || c == '-' || c == '.'
		if alnum && start < 0 {
			start = i
		}
		if !alnum && start >= 0 {
			run := pattern[start:i]
			// Short runs are pattern vocabulary
			// (const|let|var, sendBeacon, ...). Only a
			// long run can be a credential, and only
			// then is the shape check worth running.
			if len(run) >= 20 && !models.MemoKeySafe(run) {
				return false
			}
			start = -1
		}
	}
	return true
}

// Compile returns the compiled form of pattern, reusing
// the retained copy when one exists. It is a drop-in
// replacement for regexp.Compile at dynamic-pattern
// call sites; the returned regexp must not be mutated
// (regexp.Regexp has no mutators, and Longest is never
// called on a cached copy).
func Compile(pattern string) (*regexp.Regexp, error) {
	if v, ok := cache.Load(pattern); ok {
		return v.(*regexp.Regexp), nil
	}
	// A miss compiles exactly once. The first version of
	// this function compiled, then compiled again from
	// the cloned key — and once the cap filled, every
	// distinct pattern paid both compiles forever, which
	// doubled the cost it was meant to remove
	// (clipboardguard wave56 timing bound, 2026-12-31).
	// So: decide retainability first, compile the clone
	// when retaining, and skip the clone entirely when
	// the cap is already full.
	if !cacheable(pattern) || cacheSize.Load() >= MaxEntries {
		return regexp.Compile(pattern)
	}
	key := strings.Clone(pattern)
	// Compile from the clone so the retained regexp's
	// pattern string cannot pin a caller's parent
	// string either.
	re, err := regexp.Compile(key)
	if err != nil {
		return nil, err
	}
	if cacheSize.Add(1) > MaxEntries {
		cacheSize.Add(-1)
		return re, nil
	}
	if actual, loaded := cache.LoadOrStore(key, re); loaded {
		cacheSize.Add(-1)
		return actual.(*regexp.Regexp), nil
	}
	return re, nil
}

// MustCompile is Compile for patterns the caller has
// already established are valid (typically an identifier
// through regexp.QuoteMeta inside fixed syntax): it
// panics on an invalid pattern, exactly like
// regexp.MustCompile.
func MustCompile(pattern string) *regexp.Regexp {
	re, err := Compile(pattern)
	if err != nil {
		panic(`regexcache: Compile(` + quote(pattern) + `): ` + err.Error())
	}
	return re
}

// quote renders pattern for the panic message without
// importing strconv for one call site shape; it mirrors
// regexp.MustCompile's quoted-pattern panic closely
// enough for a grep to find the offending call.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('`')
	for _, r := range s {
		if r == '`' {
			b.WriteString("`+\"`\"+`")
			continue
		}
		b.WriteRune(r)
	}
	b.WriteByte('`')
	return b.String()
}

// Len reports the number of retained patterns. It is
// exported for tests and diagnostics; callers must not
// branch on it (the count is racy by nature).
func Len() int64 {
	return cacheSize.Load()
}
