package models

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"
)

// Adversarial review 2026-12-23: the signals perf
// memoisation caches capped entry count only, with a
// check-then-store race, unbounded key length, substring
// keys pinning their parent string, and secret-shaped
// keys retained verbatim. These tests pin the fixes.

func TestMemoStoreCapIsHardUnderConcurrency(t *testing.T) {
	var cache sync.Map
	var size atomic.Int64
	const capacity = 64
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				MemoStore(&cache, &size, capacity,
					fmt.Sprintf("key-%d-%d", g, i), true)
			}
		}(g)
	}
	wg.Wait()
	entries := 0
	cache.Range(func(_, _ any) bool { entries++; return true })
	if entries != capacity {
		t.Fatalf("stored %d entries, cap is %d", entries, capacity)
	}
	if size.Load() != capacity {
		t.Fatalf("size counter %d, want %d", size.Load(), capacity)
	}
}

func TestMemoStoreDuplicateReleasesReservation(t *testing.T) {
	var cache sync.Map
	var size atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			MemoStore(&cache, &size, 8, "same-key", true)
		}()
	}
	wg.Wait()
	if size.Load() != 1 {
		t.Fatalf("size counter %d after duplicate stores, want 1", size.Load())
	}
	// The released reservations leave room for other keys.
	if !MemoStore(&cache, &size, 8, "other-key", true) {
		t.Fatal("store after duplicates rejected; reservation leaked")
	}
}

func TestMemoStoreRejectsOversizeKey(t *testing.T) {
	var cache sync.Map
	var size atomic.Int64
	if MemoStore(&cache, &size, 8, strings.Repeat("a", MemoKeyMaxLen+1), true) {
		t.Fatal("oversize key stored; byte growth unbounded")
	}
	if size.Load() != 0 {
		t.Fatalf("size counter %d after rejected store, want 0", size.Load())
	}
}

func TestMemoStoreClonesSubstringKeyAndValue(t *testing.T) {
	parent := strings.Repeat("x", 4096) + "route-word" + strings.Repeat("y", 4096)
	key := parent[4096 : 4096+len("route-word")]
	var cache sync.Map
	var size atomic.Int64
	if !MemoStore(&cache, &size, 8, key, key) {
		t.Fatal("store rejected")
	}
	var storedKey, storedValue string
	cache.Range(func(k, v any) bool {
		storedKey, storedValue = k.(string), v.(string)
		return false
	})
	if storedKey != key || storedValue != key {
		t.Fatalf("stored %q/%q, want %q", storedKey, storedValue, key)
	}
	if unsafe.StringData(storedKey) == unsafe.StringData(key) {
		t.Fatal("stored key shares the parent backing array; parent pinned")
	}
	if unsafe.StringData(storedValue) == unsafe.StringData(key) {
		t.Fatal("stored value shares the parent backing array; parent pinned")
	}
}

func TestMemoHashStoreCapAndLookup(t *testing.T) {
	var cache sync.Map
	var size atomic.Int64
	for i := 0; i < 100; i++ {
		MemoHashStore(&cache, &size, 10, fmt.Sprintf("secret-%d", i), true)
	}
	entries := 0
	cache.Range(func(k, _ any) bool {
		entries++
		if _, ok := k.([16]byte); !ok {
			t.Errorf("hash cache key type %T, want [16]byte", k)
		}
		return true
	})
	if entries != 10 || size.Load() != 10 {
		t.Fatalf("entries %d size %d, want 10/10", entries, size.Load())
	}
	if v, ok := MemoHashLoad(&cache, "secret-0"); !ok || v != true {
		t.Fatalf("MemoHashLoad(secret-0) = %v,%v", v, ok)
	}
	// Oversize keys hash to fixed size and may store.
	var cache2 sync.Map
	var size2 atomic.Int64
	if !MemoHashStore(&cache2, &size2, 10, strings.Repeat("z", 100000), false) {
		t.Fatal("oversize hash store rejected")
	}
}

func TestMemoKeySafe(t *testing.T) {
	safe := []string{"users", "password-reset-confirmation", "sha256Hash",
		"oauth2_token", "owner_id", "{id}"}
	for _, key := range safe {
		if !MemoKeySafe(key) {
			t.Errorf("MemoKeySafe(%q) = false, want true", key)
		}
	}
	unsafeKeys := []string{
		"Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789", // token-shaped
		"alice@example.com",                    // email-shaped
		"550e8400-e29b-41d4-a716-446655440000", // UUID
		"507f1f77bcf86cd799439011",             // ObjectId
		"12345678",                             // numeric ID
		strings.Repeat("a", MemoKeyMaxLen+1),   // oversize
	}
	for _, key := range unsafeKeys {
		if MemoKeySafe(key) {
			t.Errorf("MemoKeySafe(%q) = true, want false", key)
		}
	}
}

func TestFoldPathSegmentDoesNotRetainSecretOrIDSegments(t *testing.T) {
	for _, segment := range []string{
		"Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789",
		"alice@example.com",
		"550e8400-e29b-41d4-a716-446655440000",
		"507f1f77bcf86cd799439011",
		"987654321",
		strings.Repeat("segment", 64),
	} {
		first := FoldPathSegment(segment)
		if _, ok := foldCache.Load(segment); ok {
			t.Errorf("foldCache retained %q verbatim", segment)
		}
		// The verdict still memoises (hash key) and a
		// repeat call agrees, including kept ID segments
		// served from the empty sentinel.
		if foldHashCacheSize.Load() < foldCacheCap {
			if _, ok := MemoHashLoad(&foldHashCache, segment); !ok {
				t.Errorf("fold verdict for %q not hash-memoised", segment)
			}
		}
		if again := FoldPathSegment(segment); again != first {
			t.Errorf("FoldPathSegment(%q) drifted: %q then %q", segment, first, again)
		}
	}
}

func TestFoldPathSegmentStillMemoisesRouteWords(t *testing.T) {
	if foldCacheSize.Load() >= foldCacheCap {
		t.Skip("foldCache already full from earlier tests")
	}
	segment := "memo-probe-route-word"
	if got := FoldPathSegment(segment); got != segment {
		t.Fatalf("FoldPathSegment(%q) = %q", segment, got)
	}
	if _, ok := foldCache.Load(segment); !ok {
		t.Fatal("route word not memoised; perf fix lost")
	}
}
