package headerpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane CF wave11 2026-12-30 second pass: a present-but
// value-dropped duplicate record vanished from list-header
// judgement, so Cache-Control public fired although the
// dropped record could carry no-store, XFO DENY / XCTO
// nosniff claimed a clean posture although the combined
// list value is neither, and Referrer-Policy unsafe-url
// claimed weak although a dropped LAST record could carry
// the overriding strict token (fallback-list semantics).
func TestReview20261230bDroppedDuplicateListHeaders(t *testing.T) {
	dropped := func(name string) models.HeaderRecord {
		return models.HeaderRecord{Name: name, Present: true}
	}
	has := func(entries []Entry, verdict string) bool {
		for _, e := range entries {
			if e.Verdict == verdict {
				return true
			}
		}
		return false
	}

	cache := Analyze([]models.Exchange{exchange("GET",
		"https://api.example.test/me", 200, authReq,
		[]models.HeaderRecord{
			dropped("cache-control"),
			hdr("cache-control", "public"),
		})})
	if has(cache, VerdictPrivatePublicCache) {
		t.Errorf("dropped CC duplicate let public fire: %+v", cache)
	}
	// Positive control: public alone still fires.
	cache = Analyze([]models.Exchange{exchange("GET",
		"https://api.example.test/me", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})})
	if !has(cache, VerdictPrivatePublicCache) {
		t.Errorf("public alone: %+v, want private-public-cache", cache)
	}

	frame := Analyze([]models.Exchange{rawExchange("GET",
		"https://api.example.test/me", 200, nil,
		[]models.HeaderRecord{
			dropped("x-frame-options"),
			hdr("x-frame-options", "DENY"),
		})})
	if !has(frame, VerdictFrameWeak) {
		t.Errorf("dropped XFO + DENY: %+v, want frame weak", frame)
	}
	xcto := Analyze([]models.Exchange{rawExchange("GET",
		"https://api.example.test/me", 200, nil,
		[]models.HeaderRecord{
			dropped("x-content-type-options"),
			hdr("x-content-type-options", "nosniff"),
		})})
	if !has(xcto, VerdictXCTOInvalid) {
		t.Errorf("dropped XCTO + nosniff: %+v, want XCTO invalid", xcto)
	}
	// Positive controls: single strong values stay clean.
	clean := Analyze([]models.Exchange{rawExchange("GET",
		"https://api.example.test/me", 200, nil,
		[]models.HeaderRecord{
			hdr("x-frame-options", "DENY"),
			hdr("x-content-type-options", "nosniff"),
		})})
	if has(clean, VerdictFrameWeak) || has(clean, VerdictXCTOInvalid) {
		t.Errorf("single strong XFO/XCTO: %+v, want clean", clean)
	}

	referrer := Analyze([]models.Exchange{rawExchange("GET",
		"https://api.example.test/me", 200, nil,
		[]models.HeaderRecord{
			hdr("referrer-policy", "unsafe-url"),
			dropped("referrer-policy"),
		})})
	if has(referrer, VerdictReferrerWeak) {
		t.Errorf("unsafe-url + dropped last RP claimed weak: %+v", referrer)
	}
	// Positive controls: unsafe alone, and dropped-first +
	// unsafe second (the unsafe token is last recognised),
	// still claim weak.
	for _, resp := range [][]models.HeaderRecord{
		{hdr("referrer-policy", "unsafe-url")},
		{dropped("referrer-policy"), hdr("referrer-policy", "unsafe-url")},
	} {
		entries := Analyze([]models.Exchange{rawExchange("GET",
			"https://api.example.test/me", 200, nil, resp)})
		if !has(entries, VerdictReferrerWeak) {
			t.Errorf("referrer %v: %+v, want weak", resp, entries)
		}
	}
}
