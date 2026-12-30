package cachepoison

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AD 2026-12-30 wave4: duplicate X-Cache records (one
// per cache layer) must all be consulted, like duplicate
// Cache-Control/Vary/Expires already are. A MISS from the
// first layer must not hide a HIT from the second.
func TestLaneADDupXCacheSecondHitCounts(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{
				hdr("x-cache", "MISS from edge1"),
				hdr("x-cache", "HIT from cache2"),
			}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)

	// Positive/negative controls: HIT first still counts,
	// all-MISS duplicates stay quiet.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{
				hdr("x-cache", "HIT from cache1"),
				hdr("x-cache", "MISS from edge2"),
			}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)

	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", "")},
			[]models.HeaderRecord{
				hdr("x-cache", "MISS from edge1"),
				hdr("x-cache", "MISS from edge2"),
			}, ""),
	})
	for _, e := range entries {
		if e.Verdict == VerdictUnkeyedCacheable {
			t.Fatalf("all-MISS duplicate X-Cache minted cacheable: %+v", entries)
		}
	}
	only(t, entries, VerdictUnkeyedPresent)

	// Duplicate Location records: a same-host first value
	// must not hide a foreign-host second value.
	entries = Analyze([]models.Exchange{
		ex("GET", "https://shop.example.test/home", 200,
			nil,
			[]models.HeaderRecord{
				hdr("cache-control", "public"),
				hdr("location", "https://shop.example.test/home"),
				hdr("location", "https://evil.example/landing"),
			}, ""),
	})
	only(t, entries, VerdictForeignHost)
}
