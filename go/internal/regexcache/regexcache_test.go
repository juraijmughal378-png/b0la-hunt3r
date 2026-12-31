package regexcache

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// resetCache empties the package cache so a test can
// observe retention from a known state. Tests in this
// package run sequentially (no t.Parallel), so this
// cannot race another test.
func resetCache(t *testing.T) {
	t.Helper()
	cache.Range(func(k, _ any) bool {
		cache.Delete(k)
		return true
	})
	cacheSize.Store(0)
	t.Cleanup(func() {
		cache.Range(func(k, _ any) bool {
			cache.Delete(k)
			return true
		})
		cacheSize.Store(0)
	})
}

func TestCompileReusesRetainedCopy(t *testing.T) {
	resetCache(t)
	pat := `\blaneDProbeName\s*=`
	a, err := Compile(pat)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Compile(pat)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("second Compile returned a fresh regexp, want the retained copy")
	}
	if Len() != 1 {
		t.Fatalf("Len() = %d, want 1", Len())
	}
	if !a.MatchString("laneDProbeName = eval") {
		t.Fatal("retained regexp does not match its pattern")
	}
}

func TestMustCompilePanicsOnInvalid(t *testing.T) {
	resetCache(t)
	defer func() {
		if recover() == nil {
			t.Fatal("MustCompile(`(`) did not panic")
		}
	}()
	_ = MustCompile(`(`)
}

func TestCompileErrorNotCached(t *testing.T) {
	resetCache(t)
	for i := 0; i < 3; i++ {
		if _, err := Compile(`[a-`); err == nil {
			t.Fatal("Compile(`[a-`) succeeded, want error")
		}
	}
	if Len() != 0 {
		t.Fatalf("Len() = %d after invalid patterns, want 0", Len())
	}
}

func TestLongPatternNotRetained(t *testing.T) {
	resetCache(t)
	pat := `\b` + strings.Repeat("a", MaxPatternLen) + `\b`
	re, err := Compile(pat)
	if err != nil {
		t.Fatal(err)
	}
	if re == nil {
		t.Fatal("Compile returned nil regexp")
	}
	if Len() != 0 {
		t.Fatalf("Len() = %d, want 0 for an over-length pattern", Len())
	}
}

// A token-shaped identifier inside pattern syntax must
// not be retained verbatim for the process lifetime:
// the pattern still compiles and matches, it is simply
// never stored.
func TestSecretShapedPatternNotRetained(t *testing.T) {
	resetCache(t)
	// 40-hex run: token-shaped by models.MemoKeySafe.
	name := "0123456789abcdef0123456789abcdef01234567"
	pat := `\b` + name + `\s*=`
	re, err := Compile(pat)
	if err != nil {
		t.Fatal(err)
	}
	if !re.MatchString(name + " = 1") {
		t.Fatal("unretained regexp does not match")
	}
	if Len() != 0 {
		t.Fatalf("Len() = %d, want 0 for a secret-shaped pattern", Len())
	}
}

// Ordinary long identifier vocabulary stays cacheable:
// the secret gate must not reject the guard working set.
func TestOrdinaryIdentifierPatternRetained(t *testing.T) {
	resetCache(t)
	pat := `(?:^|[^\w$.])sendBeaconAliasName\s*\.\s*(call|apply)\s*\(`
	if _, err := Compile(pat); err != nil {
		t.Fatal(err)
	}
	if Len() != 1 {
		t.Fatalf("Len() = %d, want 1", Len())
	}
}

func TestConcurrentCompileSamePattern(t *testing.T) {
	resetCache(t)
	pat := `\blaneDConcurrentName\s*\(`
	var wg sync.WaitGroup
	results := make([]any, 64)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = MustCompile(pat)
		}(i)
	}
	wg.Wait()
	for i := 1; i < len(results); i++ {
		if results[i] != results[0] {
			t.Fatalf("goroutine %d got a different regexp copy", i)
		}
	}
	if Len() != 1 {
		t.Fatalf("Len() = %d, want 1", Len())
	}
}

// The cap is hard: distinct-pattern variety beyond
// MaxEntries compiles fresh and stores nothing more,
// and Len never exceeds the cap.
func TestCapIsHardBound(t *testing.T) {
	resetCache(t)
	for i := 0; i < MaxEntries+64; i++ {
		pat := fmt.Sprintf(`\blaneDCapName%d\s*=`, i)
		if _, err := Compile(pat); err != nil {
			t.Fatal(err)
		}
	}
	if Len() != MaxEntries {
		t.Fatalf("Len() = %d, want exactly MaxEntries=%d", Len(), MaxEntries)
	}
}

// FuzzCompileEquivalence: for any pattern, the cached
// compile must agree with regexp.Compile on success,
// on matching, and (when retained) on identity across
// calls. A hostile pattern must never panic Compile or
// poison the cache for a later identical call.
func FuzzCompileEquivalence(f *testing.F) {
	f.Add(`\bname\s*=`)
	f.Add(`(`)
	f.Add(`[a-z]+`)
	f.Add(``)
	f.Add(`\b` + "0123456789abcdef0123456789abcdef01234567" + `\b`)
	f.Fuzz(func(t *testing.T, pattern string) {
		want, wantErr := regexp.Compile(pattern)
		got, gotErr := Compile(pattern)
		if (wantErr == nil) != (gotErr == nil) {
			t.Fatalf("pattern %q: err %v, want %v", pattern, gotErr, wantErr)
		}
		if wantErr != nil {
			return
		}
		for _, s := range []string{"", "name = 1", "abc", "a=b"} {
			if got.MatchString(s) != want.MatchString(s) {
				t.Fatalf("pattern %q on %q: match differs", pattern, s)
			}
		}
		again, err := Compile(pattern)
		if err != nil {
			t.Fatalf("pattern %q: second Compile err %v", pattern, err)
		}
		if cacheable(pattern) && again != got {
			// Identity holds unless the cap filled
			// between calls; Len at cap is the only
			// legitimate reason for a fresh copy.
			if Len() < MaxEntries {
				t.Fatalf("pattern %q: retained copy not reused", pattern)
			}
		}
	})
}

// BenchmarkCompileUncached is the pre-cache cost of
// the same pattern, for the A/B in docs/benchmarks.md.
func BenchmarkCompileUncached(b *testing.B) {
	pat := `\blaneDBenchName\s*(?:\+\+|--)`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = regexp.Compile(pat)
	}
}

func BenchmarkCompileCached(b *testing.B) {
	pat := `\blaneDBenchName\s*(?:\+\+|--)`
	_ = MustCompile(pat)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = MustCompile(pat)
	}
}
