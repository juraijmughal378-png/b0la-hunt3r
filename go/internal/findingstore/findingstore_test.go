package findingstore

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sync"
	"testing"
)

func base() Finding {
	return Finding{
		Title:        "Order readable by another user",
		Class:        "bola-read",
		OwnerLabel:   "victim",
		AccessedAs:   "attacker",
		Method:       "GET",
		URL:          "https://api.example.com/api/orders/12345",
		MarkerSHA256: "aaaa",
		Reportable:   true,
	}
}

func TestSameFindingDifferentObjectIDDedupes(t *testing.T) {
	s := New()
	if !s.Add(base()) {
		t.Fatal("first Add should be new")
	}
	// Re-run: re-planted canary — different object id,
	// different marker, drifted query, reworded title.
	again := base()
	again.URL = "https://api.example.com/api/orders/98765?expand=items&page=2"
	again.MarkerSHA256 = "bbbb"
	again.Title = "BOLA: order disclosure"
	if s.Add(again) {
		t.Fatal("same hole with new object id/marker should dedupe")
	}
	if s.Len() != 1 {
		t.Fatalf("Len = %d, want 1", s.Len())
	}
	if got := s.All()[0]; got.MarkerSHA256 != "aaaa" {
		t.Fatalf("first evidence should win, got marker %q", got.MarkerSHA256)
	}
	if !s.Has(again) {
		t.Fatal("Has should see the duplicate fingerprint")
	}
}

func TestIDShapesTemplate(t *testing.T) {
	cases := map[string]string{
		"https://h.test/api/orders/12345":                               "https://h.test/api/orders/{id}",
		"https://h.test/api/orders/12345?x=1#frag":                      "https://h.test/api/orders/{id}",
		"https://h.test/api/users/550e8400-e29b-41d4-a716-446655440000": "https://h.test/api/users/{id}",
		"https://h.test/api/files/deadbeefdeadbeef99":                   "https://h.test/api/files/{id}",
		"https://h.test/api/sessions/Xk9fQ2mZ8pL4wR7tY3nB6vC1":          "https://h.test/api/sessions/{id}",
		"https://h.test/api/orders/ord_12345":                           "https://h.test/api/orders/ord_{id}",
		"https://h.test/api/files/12345.pdf":                            "https://h.test/api/files/{id}.pdf",
		"https://H.TEST/API/v2/oauth2/token":                            "https://h.test/API/v2/oauth2/token",
		"/api/orders/42/items/7":                                        "/api/orders/{id}/items/{id}",
		"https://h.test/":                                               "https://h.test/",
		"https://h.test":                                                "https://h.test/",
		"https://h.test/api/administratorsettings/overview":             "https://h.test/api/administratorsettings/overview",
	}
	for in, want := range cases {
		if got := TemplateURL(in); got != want {
			t.Errorf("TemplateURL(%q) = %q, want %q", in, got, want)
		}
	}
	// UUID and numeric instances of one route dedupe.
	a, b := base(), base()
	a.URL = "https://api.example.com/api/orders/550e8400-e29b-41d4-a716-446655440000"
	b.URL = "https://api.example.com/api/orders/12345"
	if Fingerprint(a) != Fingerprint(b) {
		t.Fatal("uuid and numeric ids on same route should share fingerprint")
	}
}

func TestDifferentIdentityDoesNotDedupe(t *testing.T) {
	mutations := map[string]func(*Finding){
		"class":      func(f *Finding) { f.Class = "bola-write" },
		"method":     func(f *Finding) { f.Method = "DELETE" },
		"owner":      func(f *Finding) { f.OwnerLabel = "admin" },
		"accessedAs": func(f *Finding) { f.AccessedAs = "anonymous" },
		"route":      func(f *Finding) { f.URL = "https://api.example.com/api/invoices/12345" },
		"host":       func(f *Finding) { f.URL = "https://other.example.com/api/orders/12345" },
	}
	for name, mutate := range mutations {
		s := New()
		s.Add(base())
		other := base()
		mutate(&other)
		if Fingerprint(other) == Fingerprint(base()) {
			t.Errorf("%s change must change fingerprint", name)
		}
		if !s.Add(other) {
			t.Errorf("%s change should be a new finding", name)
		}
		if s.Len() != 2 {
			t.Errorf("%s: Len = %d, want 2", name, s.Len())
		}
	}
	// Case drift in class/method is not a new finding.
	s := New()
	s.Add(base())
	drift := base()
	drift.Class, drift.Method = "BOLA-Read", "get"
	if s.Add(drift) {
		t.Fatal("class/method case drift should dedupe")
	}
}

func TestAllSortedByFingerprint(t *testing.T) {
	s := New()
	for i := 0; i < 20; i++ {
		f := base()
		f.URL = fmt.Sprintf("https://api.example.com/api/resource%d/1", i)
		s.Add(f)
	}
	all := s.All()
	if len(all) != 20 {
		t.Fatalf("All len = %d, want 20", len(all))
	}
	for i := 1; i < len(all); i++ {
		if Fingerprint(all[i-1]) >= Fingerprint(all[i]) {
			t.Fatalf("All not sorted by fingerprint at %d", i)
		}
	}
}

func TestConcurrentAddsRaceSafe(t *testing.T) {
	s := New()
	const workers, perWorker = 16, 100
	var wg sync.WaitGroup
	var mu sync.Mutex
	newCount := 0
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				// Half shared duplicates (same route,
				// varying ids), half worker-unique.
				f := base()
				if i%2 == 0 {
					f.URL = fmt.Sprintf("https://api.example.com/api/orders/%d", i)
				} else {
					f.URL = fmt.Sprintf("https://api.example.com/api/w%d/r%d/1", w, i)
				}
				if s.Add(f) {
					mu.Lock()
					newCount++
					mu.Unlock()
				}
				_ = s.Len()
				_ = s.Has(f)
			}
		}(w)
	}
	wg.Wait()
	// 1 shared route + workers*(perWorker/2) unique.
	want := 1 + workers*(perWorker/2)
	if s.Len() != want {
		t.Fatalf("Len = %d, want %d", s.Len(), want)
	}
	if newCount != want {
		t.Fatalf("Add reported %d new, want %d (exactly one winner per fingerprint)", newCount, want)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	s := New()
	s.Add(base())
	other := base()
	other.Class, other.Method = "bola-write", "PUT"
	other.URL = "https://api.example.com/api/orders/777"
	other.Reportable = false
	s.Add(other)

	data, err := s.Save()
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	// Deterministic: saving again yields identical bytes.
	again, _ := s.Save()
	if string(data) != string(again) {
		t.Fatal("Save not deterministic")
	}

	loaded := New()
	if err := loaded.Load(data); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !reflect.DeepEqual(loaded.All(), s.All()) {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", loaded.All(), s.All())
	}
	// Loaded store still dedupes against re-runs.
	rerun := base()
	rerun.URL = "https://api.example.com/api/orders/31337"
	rerun.MarkerSHA256 = "cccc"
	if loaded.Add(rerun) {
		t.Fatal("loaded store should dedupe re-run finding")
	}

	// Standard json.Marshal/Unmarshal path too.
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var viaJSON Store
	if err := json.Unmarshal(raw, &viaJSON); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if viaJSON.Len() != 2 {
		t.Fatalf("viaJSON Len = %d, want 2", viaJSON.Len())
	}
}

func TestLoadInvalidLeavesStoreUnchanged(t *testing.T) {
	s := New()
	s.Add(base())
	if err := s.Load([]byte("{not json")); err == nil {
		t.Fatal("Load of invalid JSON should error")
	}
	if s.Len() != 1 {
		t.Fatalf("failed Load mutated store: Len = %d, want 1", s.Len())
	}
}

func TestZeroValueUsable(t *testing.T) {
	var s Store
	if s.Len() != 0 || len(s.All()) != 0 {
		t.Fatal("zero store should be empty")
	}
	if !s.Add(base()) || s.Add(base()) {
		t.Fatal("zero store Add/dedupe broken")
	}
	data, err := s.Save()
	if err != nil || len(data) == 0 {
		t.Fatalf("zero store Save: %v", err)
	}
}
