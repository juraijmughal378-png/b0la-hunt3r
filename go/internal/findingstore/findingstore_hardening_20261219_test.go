package findingstore

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// Hardening 2026-12-19: markers spelled fullwidth, split by
// dots/underscores/slashes, or riding in the URL authority /
// scheme were persisted verbatim; JSON-style and quoted
// labelled secrets, Authorization: Token and later Cookie
// pairs leaked; class separator drift and IPv6 spelling drift
// split one finding into many; Load silently accepted null
// fields; Add could grow the store past the Load caps so its
// own Save was unloadable. There is no file API in this
// package (Save/Load are bytes), so atomicity is pinned as
// in-memory snapshot consistency under concurrent Load/Save.

const marker20261219 = "b0la-canary-0123456789abcdef0123456789abcdef"
const entropy20261219 = "0123456789abcdef0123456789abcdef"

func assertNoMarker20261219(t *testing.T, name string, f Finding) {
	t.Helper()
	s := New()
	if !s.Add(f) {
		t.Fatalf("%s: first Add should be new", name)
	}
	stored := s.All()[0]
	data, err := s.Save()
	if err != nil {
		t.Fatalf("%s: Save: %v", name, err)
	}
	blob := string(data) + stored.Title + stored.Class + stored.OwnerLabel +
		stored.AccessedAs + stored.Method + stored.URL + stored.MarkerSHA256 +
		TemplateURL(f.URL)
	for _, leak := range []string{marker20261219, entropy20261219, "canary"} {
		if strings.Contains(strings.ToLower(blob), leak) {
			t.Errorf("%s: persisted/returned data leaks %q:\n%s", name, leak, blob)
		}
	}
	if Fingerprint(stored) != Fingerprint(f) {
		t.Errorf("%s: stored fingerprint differs from original", name)
	}
	loaded := New()
	if err := loaded.Load(data); err != nil {
		t.Fatalf("%s: Load own Save: %v", name, err)
	}
	if loaded.Add(f) || loaded.Len() != 1 {
		t.Errorf("%s: reloaded store counts the same hole as new", name)
	}
	data2, err := loaded.Save()
	if err != nil || string(data) != string(data2) {
		t.Errorf("%s: Save/Load/Save not identical (%v)", name, err)
	}
}

func TestHardening20261219MarkerSpellingsNeverPersist(t *testing.T) {
	fullwidth := "ｂ０ｌａ－ｃａｎａｒｙ－０１２３４５６７８９ａｂｃｄｅｆ０１２３４５６７８９ａｂｃｄｅｆ"
	dotSplit := strings.Join(strings.Split(marker20261219, ""), ".")

	cases := map[string]func(*Finding){
		"fullwidth title":  func(f *Finding) { f.Title = "leak " + fullwidth },
		"fullwidth class":  func(f *Finding) { f.Class = fullwidth },
		"fullwidth owner":  func(f *Finding) { f.OwnerLabel = "owner-" + fullwidth },
		"dot-split title":  func(f *Finding) { f.Title = "leak " + dotSplit },
		"underscore title": func(f *Finding) { f.Title = "leak b0la_canary_" + entropy20261219 },
		"marker host": func(f *Finding) {
			f.URL = "https://" + marker20261219 + ".h.test/api/orders/123"
		},
		"marker scheme": func(f *Finding) { f.URL = marker20261219 + ":orders/123" },
		"marker split across path segments": func(f *Finding) {
			f.URL = "https://h.test/api/b0la/canary/" + entropy20261219 + "/orders/123"
		},
		"marker split prefix segment": func(f *Finding) {
			f.URL = "https://h.test/api/b0la-canary-/" + entropy20261219 + "/orders/123"
		},
	}
	for name, mutate := range cases {
		f := base()
		mutate(&f)
		assertNoMarker20261219(t, name, f)
	}
}

func TestHardening20261219LabelledSecretFormsNeverPersist(t *testing.T) {
	cases := []struct {
		title string
		leaks []string
	}{
		{`{"password": "hunter2value"}`, []string{"hunter2value"}},
		{`password="correct horse battery staple" end`, []string{"correct", "horse", "battery", "staple"}},
		{`password='correct horse battery staple' end`, []string{"correct", "horse", "battery", "staple"}},
		{`Authorization: Token abcdef123456789`, []string{"abcdef123456789"}},
		{`Cookie: theme=dark; auth=secretvalue123; sessionid=othersecret456`,
			[]string{"secretvalue123", "othersecret456"}},
		{"ｐａｓｓｗｏｒｄ＝ｈｕｎｔｅｒ２ｖａｌｕｅ", []string{"hunter2value", "ｈｕｎｔｅｒ"}},
		{`X-Api-Key: abcdef123456789`, []string{"abcdef123456789"}},
	}
	for _, tc := range cases {
		f := base()
		f.Title = tc.title
		s := New()
		s.Add(f)
		data, err := s.Save()
		if err != nil {
			t.Fatal(err)
		}
		blob := string(data) + s.All()[0].Title
		for _, leak := range tc.leaks {
			if strings.Contains(blob, leak) {
				t.Errorf("title %q leaks %q via %q", tc.title, leak, s.All()[0].Title)
			}
		}
		if !strings.Contains(s.All()[0].Title, "[redacted]") {
			t.Errorf("title %q: no redaction marker in %q", tc.title, s.All()[0].Title)
		}
	}
	// Same forms in an identity field: redacted at rest, and
	// the fingerprint invariant still holds across reload.
	f := base()
	f.OwnerLabel = `{"password": "hunter2value"}`
	s := New()
	s.Add(f)
	if strings.Contains(s.All()[0].OwnerLabel, "hunter2value") {
		t.Fatalf("owner label leaks secret: %q", s.All()[0].OwnerLabel)
	}
	if Fingerprint(s.All()[0]) != Fingerprint(f) {
		t.Fatal("stored fingerprint differs from original")
	}
	data, _ := s.Save()
	loaded := New()
	if err := loaded.Load(data); err != nil || loaded.Add(f) {
		t.Fatalf("reload dedupe broken: %v", err)
	}
}

func TestHardening20261219DedupeCaseAndSeparatorVariants(t *testing.T) {
	// Class is a fixed vocabulary: case and separator drift
	// (kebab/snake/dot/slash/space) is one finding.
	s := New()
	s.Add(base())
	for _, class := range []string{
		"BOLA-READ", "bola_read", "bola.read", "bola/read",
		"bola read", "bola--read", " bola_read ",
	} {
		f := base()
		f.Class = class
		f.Method = "get"
		if Fingerprint(f) != Fingerprint(base()) {
			t.Errorf("class %q split the fingerprint", class)
		}
		if s.Add(f) {
			t.Errorf("class %q counted as new", class)
		}
	}
	if s.Len() != 1 {
		t.Fatalf("Len = %d, want 1", s.Len())
	}
	// Identity labels stay case-significant (pinned guard).
	a, b := base(), base()
	a.OwnerLabel, b.OwnerLabel = "Victim", "victim"
	if Fingerprint(a) == Fingerprint(b) {
		t.Fatal("owner case must stay significant")
	}
	a, b = base(), base()
	a.AccessedAs, b.AccessedAs = "Attacker", "attacker"
	if Fingerprint(a) == Fingerprint(b) {
		t.Fatal("accessed-as case must stay significant")
	}
	// IPv6 / v4-mapped host spellings are one host.
	templates := map[string]string{
		"https://[0:0:0:0:0:0:0:1]/api/orders/1":                         "https://[::1]/api/orders/{id}",
		"https://[::ffff:127.0.0.1]/api/orders/1":                        "https://127.0.0.1/api/orders/{id}",
		"https://[2001:0DB8:0000:0000:0000:0000:0000:0001]/api/orders/1": "https://[2001:db8::1]/api/orders/{id}",
	}
	for in, want := range templates {
		if got := TemplateURL(in); got != want {
			t.Errorf("TemplateURL(%q) = %q, want %q", in, got, want)
		}
	}
	// Duplicate entries in a loaded document that differ only
	// by class/method case+separator and object id: first wins.
	dup := `{"findings":[` +
		`{"title":"first","class":"bola-read","owner_label":"victim","accessed_as":"attacker","method":"GET","url":"https://h.test/api/orders/1","marker_sha256":"aaaa","reportable":true},` +
		`{"title":"second","class":"BOLA_READ","owner_label":"victim","accessed_as":"attacker","method":"get","url":"https://h.test/api/orders/2","marker_sha256":"bbbb","reportable":false}]}`
	loaded := New()
	if err := loaded.Load([]byte(dup)); err != nil {
		t.Fatal(err)
	}
	if loaded.Len() != 1 || loaded.All()[0].Title != "first" {
		t.Fatalf("Load case/separator duplicate first-wins broken: %+v", loaded.All())
	}
	// Duplicate / case-variant keys spelled with unicode
	// escapes are still duplicate / non-canonical keys.
	for _, data := range []string{
		`{"findings":[],"find\u0069ngs":[]}`,
		`{"FIND\u0049NGS":[]}`,
		`{"findings":[{"title":"x","tit\u006ce":"y"}]}`,
	} {
		st := New()
		st.Add(base())
		before, _ := st.Save()
		if err := st.Load([]byte(data)); err == nil {
			t.Errorf("Load(%s) accepted", data)
		}
		after, _ := st.Save()
		if string(before) != string(after) {
			t.Errorf("Load(%s) mutated store", data)
		}
	}
}

func TestHardening20261219LoadNullFieldsRejectedAtomically(t *testing.T) {
	for _, data := range []string{
		`{"findings":[{"title":null}]}`,
		`{"findings":[{"class":null}]}`,
		`{"findings":[{"owner_label":null}]}`,
		`{"findings":[{"accessed_as":null}]}`,
		`{"findings":[{"method":null}]}`,
		`{"findings":[{"url":null}]}`,
		`{"findings":[{"marker_sha256":null}]}`,
		`{"findings":[{"reportable":null}]}`,
		`{"findings":[{"title":"ok","url":null}]}`,
	} {
		s := New()
		s.Add(base())
		before, _ := s.Save()
		if err := s.Load([]byte(data)); err == nil {
			t.Errorf("Load(%s) accepted null field", data)
		}
		after, _ := s.Save()
		if string(before) != string(after) || s.Len() != 1 {
			t.Errorf("Load(%s) mutated store", data)
		}
	}
}

func TestHardening20261219CapsBoundaries(t *testing.T) {
	// Document size: exactly at the cap loads, one byte over
	// is rejected and leaves the store unchanged.
	empty := `{"findings":[]}`
	atCap := empty + strings.Repeat(" ", maxStoreBytes-len(empty))
	s := New()
	s.Add(base())
	if err := s.Load([]byte(atCap)); err != nil || s.Len() != 0 {
		t.Fatalf("Load at size cap = %v, Len=%d", err, s.Len())
	}
	s.Add(base())
	before, _ := s.Save()
	if err := s.Load([]byte(atCap + " ")); err == nil {
		t.Fatal("Load one byte over size cap accepted")
	}
	after, _ := s.Save()
	if string(before) != string(after) {
		t.Fatal("oversize Load mutated store")
	}

	// Finding count: exactly at the cap loads; Add then fails
	// closed for a new finding instead of growing past the
	// cap into a store whose own Save cannot be loaded.
	var sb strings.Builder
	sb.WriteString(`{"findings":[`)
	for i := 0; i < maxStoreFindings; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"url":"https://h.test/r%d/1"}`, i)
	}
	sb.WriteString(`]}`)
	full := New()
	if err := full.Load([]byte(sb.String())); err != nil {
		t.Fatalf("Load at count cap: %v", err)
	}
	if full.Len() != maxStoreFindings {
		t.Fatalf("Len = %d, want cap %d", full.Len(), maxStoreFindings)
	}
	extra := Finding{URL: "https://h.test/brand-new-route/1"}
	if full.Add(extra) {
		t.Fatal("Add past count cap reported new")
	}
	if full.Len() != maxStoreFindings {
		t.Fatalf("Add past cap grew store: Len=%d", full.Len())
	}
	data, err := full.Save()
	if err != nil {
		t.Fatalf("Save at count cap: %v", err)
	}
	reloaded := New()
	if err := reloaded.Load(data); err != nil || reloaded.Len() != maxStoreFindings {
		t.Fatalf("reload at count cap: %v Len=%d", err, reloaded.Len())
	}

	// A single oversized field must not silently produce a
	// Save document Load would reject: Save fails closed and
	// the in-memory finding is not lost.
	huge := base()
	// "<" is JSON-escaped to \u003c (6 bytes), so a 6 MiB
	// field serialises past the 32 MiB document cap.
	huge.OwnerLabel = strings.Repeat("<", 6<<20)
	st := New()
	if !st.Add(huge) {
		t.Fatal("huge-field Add should be new in memory")
	}
	if _, err := st.Save(); err == nil {
		t.Fatal("Save over size cap succeeded; its output would be unloadable")
	}
	if st.Len() != 1 || len(st.All()[0].OwnerLabel) != 6<<20 {
		t.Fatal("failed Save lost the in-memory finding")
	}
}

func TestHardening20261219ConcurrentLoadSaveAtomicSnapshots(t *testing.T) {
	mk := func(prefix string) []byte {
		s := New()
		for i := 0; i < 50; i++ {
			f := base()
			f.Title = fmt.Sprintf("%s-%d", prefix, i)
			f.URL = fmt.Sprintf("https://h.test/%s%d/1", prefix, i)
			s.Add(f)
		}
		data, err := s.Save()
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	saveA, saveB := mk("alpha"), mk("beta")
	s := New()
	if err := s.Load(saveA); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan string, 16)
	// One loader alternating whole stores; readers must only
	// ever observe one complete set or the other, never a
	// torn mix (Load swaps atomically, Save/All snapshot).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			data := saveA
			if i%2 == 1 {
				data = saveB
			}
			if err := s.Load(data); err != nil {
				errs <- fmt.Sprintf("Load: %v", err)
				return
			}
		}
	}()
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				all := s.All()
				if len(all) != 50 {
					errs <- fmt.Sprintf("All len %d, want 50", len(all))
					return
				}
				prefix := strings.SplitN(all[0].Title, "-", 2)[0]
				for _, f := range all {
					if !strings.HasPrefix(f.Title, prefix+"-") {
						errs <- fmt.Sprintf("torn snapshot: %q among %q set", f.Title, prefix)
						return
					}
				}
				data, err := s.Save()
				if err != nil {
					errs <- fmt.Sprintf("Save: %v", err)
					return
				}
				fresh := New()
				if err := fresh.Load(data); err != nil || fresh.Len() != 50 {
					errs <- fmt.Sprintf("snapshot reload: %v Len=%d", err, fresh.Len())
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}

	// Returned slices/bytes are copies: mutating them, or the
	// Load input after Load, cannot corrupt the store.
	st := New()
	st.Add(base())
	all := st.All()
	all[0].Title = "mutated"
	if st.All()[0].Title == "mutated" {
		t.Fatal("All() aliases store state")
	}
	data, _ := st.Save()
	for i := range data {
		data[i] = 'x'
	}
	data2, _ := st.Save()
	if strings.Contains(string(data2), "xxxx") {
		t.Fatal("Save() bytes alias store state")
	}
	input, _ := st.Save()
	loaded := New()
	if err := loaded.Load(input); err != nil {
		t.Fatal(err)
	}
	for i := range input {
		input[i] = 'y'
	}
	if loaded.Len() != 1 || loaded.All()[0].Title != base().Title {
		t.Fatal("Load input aliases store state")
	}
}
