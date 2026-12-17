package findingstore

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Hardening wave 53 (2026-12-17): wave 27 redacted only the
// exact lowercase marker spelling and URL userinfo, so
// percent-encoded / upper-case markers, query and fragment
// secrets, matrix parameters, JWTs and bearer/kv secrets
// were still persisted; a marker in an identity field broke
// the fingerprint invariant (stored finding fingerprinted
// differently, so a reload resurrected it as new);
// TemplateURL leaked userinfo when the URL was unparseable;
// identity padding split one finding into many; Load had no
// size/count/depth bounds, silently coerced invalid UTF-8
// and lone surrogates, and leaked object keys in errors;
// nil-store writes panicked.

const wave53Marker = "b0la-canary-0123456789abcdef0123456789abcdef"

func TestWave53EncodedMarkersAndSecretsNeverPersist(t *testing.T) {
	pctMarker := "b0la-canary-%30%31%32%33%34%35%36%37%38%39abcdef%30%31%32%33%34%35%36%37%38%39abcdef"
	upperMarker := "B0LA-CANARY-0123456789ABCDEF0123456789ABCDEF"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U=="
	secrets := []string{
		wave53Marker, pctMarker, upperMarker,
		"0123456789abcdef0123456789abcdef", // marker entropy alone
		"hunter2", "bob:", "api_key=AKIAIOSFODNN7EXAMPLE",
		"AKIAIOSFODNN7EXAMPLE", "sessionsecretvalue",
		"matrixsecretvalue", jwt, "bearertokenvalue123",
		"dXNlcjpwYXNz", "alice@example.com",
		"ghp_1234567890abcdefghijklmnopqrstuv",
	}
	f := base()
	f.Title = "leak " + pctMarker + " Bearer bearertokenvalue123 " +
		"password=hunter2 alice@example.com " + jwt +
		" ghp_1234567890abcdefghijklmnopqrstuv Basic dXNlcjpwYXNz" +
		" -----BEGIN PRIVATE KEY----- abcdefsecret -----END PRIVATE KEY-----" +
		" split b0la\u200b-canary- 0123456789abcdef0123456789abcdef"
	f.Class = "bola-read-" + upperMarker
	f.OwnerLabel = "owner-" + wave53Marker
	f.AccessedAs = "as-" + pctMarker
	f.Method = "GET"
	f.URL = "https://bob:hunter2@api.example.com/api/users/alice@example.com/" +
		jwt + "/orders/12345;jsessionid=matrixsecretvalue" +
		"?api_key=AKIAIOSFODNN7EXAMPLE&session=sessionsecretvalue" +
		"#access_token=sessionsecretvalue"
	f.MarkerSHA256 = "  " + upperMarker + "  "

	s := New()
	if !s.Add(f) {
		t.Fatal("first Add should be new")
	}
	stored := s.All()[0]
	if stored.MarkerSHA256 != canary.Hash(wave53Marker) {
		t.Fatalf("encoded/upper marker not converted to canonical hash: %q", stored.MarkerSHA256)
	}
	// Fingerprint invariant: the stored (sanitised) finding
	// must fingerprint exactly like the original, or a
	// Save/Load round trip resurrects it as new.
	if Fingerprint(stored) != Fingerprint(f) {
		t.Fatalf("stored fingerprint %s != original %s", Fingerprint(stored), Fingerprint(f))
	}
	data, err := s.Save()
	if err != nil {
		t.Fatal(err)
	}
	blob := string(data) + stored.Title + stored.Class + stored.OwnerLabel +
		stored.AccessedAs + stored.Method + stored.URL + TemplateURL(f.URL)
	for _, leak := range secrets {
		if strings.Contains(blob, leak) {
			t.Errorf("persisted/returned data leaks %q:\n%s", leak, blob)
		}
	}
	// Reload: original still dedupes, and re-saving the
	// reloaded store is byte-identical (redaction idempotent,
	// no hash-of-hash drift).
	loaded := New()
	if err := loaded.Load(data); err != nil {
		t.Fatal(err)
	}
	if loaded.Add(f) || loaded.Len() != 1 {
		t.Fatal("reloaded store counts the same hole as new")
	}
	data2, err := loaded.Save()
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(data2) {
		t.Fatalf("Save/Load/Save not identical:\n%s\n%s", data, data2)
	}

	// Unparseable URLs must not leak userinfo through the
	// stored URL or the template either.
	for _, raw := range []string{
		"https://bob:hunter2@h.test:badport/api/orders/123",
		"//bob:hunter2@h.test:badport/api/orders/123",
		"https://bob:hunter2@h.test/api/%zz/123?api_key=hunter2",
		"mailto:alice@example.com",
	} {
		g := base()
		g.URL = raw
		st := New()
		st.Add(g)
		out := st.All()[0].URL + "|" + TemplateURL(raw)
		for _, leak := range []string{"hunter2", "bob:", "alice@example.com"} {
			if strings.Contains(out, leak) {
				t.Errorf("URL %q leaks %q via %q", raw, leak, out)
			}
		}
		if Fingerprint(st.All()[0]) != Fingerprint(g) {
			t.Errorf("URL %q: stored fingerprint differs from original", raw)
		}
	}
}

func TestWave53IdentityPaddingCanonical(t *testing.T) {
	dedupe := [][2]func(*Finding){
		{func(f *Finding) { f.Method = " GET " }, func(f *Finding) { f.Method = "get" }},
		{func(f *Finding) { f.Method = "\ufeff\u200bGET\u00a0" }, func(f *Finding) { f.Method = "GET" }},
		{func(f *Finding) { f.Method = "ＧＥＴ" }, func(f *Finding) { f.Method = "GET" }},
		{func(f *Finding) { f.Class = " BOLA-Read " }, func(f *Finding) { f.Class = "bola-read" }},
		{func(f *Finding) { f.Class = "ｂｏｌａ－ｒｅａｄ" }, func(f *Finding) { f.Class = "bola-read" }},
		{func(f *Finding) { f.Class = "bola\u200b-read" }, func(f *Finding) { f.Class = "bola-read" }},
		{func(f *Finding) { f.OwnerLabel = " victim " }, func(f *Finding) { f.OwnerLabel = "victim" }},
		{func(f *Finding) { f.OwnerLabel = "\ufeffvictim\u200b" }, func(f *Finding) { f.OwnerLabel = "victim" }},
		{func(f *Finding) { f.OwnerLabel = "alice  smith" }, func(f *Finding) { f.OwnerLabel = "alice\u00a0smith" }},
		{func(f *Finding) { f.AccessedAs = "\u200battacker\ufeff" }, func(f *Finding) { f.AccessedAs = "attacker" }},
	}
	for i, pair := range dedupe {
		a, b := base(), base()
		pair[0](&a)
		pair[1](&b)
		if Fingerprint(a) != Fingerprint(b) {
			t.Errorf("case %d: padding split fingerprint (%q/%q vs %q/%q)",
				i, a.Class+"/"+a.OwnerLabel+"/"+a.Method, a.AccessedAs,
				b.Class+"/"+b.OwnerLabel+"/"+b.Method, b.AccessedAs)
		}
	}
	// Identity labels stay case-significant (existing pin).
	a, b := base(), base()
	a.OwnerLabel, b.OwnerLabel = "Victim", "victim"
	if Fingerprint(a) == Fingerprint(b) {
		t.Fatal("owner case must stay significant")
	}
	// Normal finding fingerprint is unchanged by wave 53.
	if got := Fingerprint(base()); got != "5f1df9136be70b9a9026d8545e4bda710f8b7fa34bffee68ca1de325805082c2" {
		t.Fatalf("base fingerprint changed: %s", got)
	}
}

func TestWave53LoadCorruptBoundedFailClosed(t *testing.T) {
	// Nil-store writes fail closed instead of panicking.
	var nilStore *Store
	if nilStore.Add(base()) {
		t.Fatal("nil store Add should report not-new")
	}
	if err := nilStore.Load([]byte(`{"findings":[]}`)); err == nil {
		t.Fatal("nil store Load should error")
	}
	if err := nilStore.UnmarshalJSON([]byte(`{"findings":[]}`)); err == nil {
		t.Fatal("nil store UnmarshalJSON should error")
	}

	bad := map[string][]byte{
		"invalid utf8":    []byte("{\"findings\":[{\"title\":\"\xff\"}]}"),
		"lone surrogate":  []byte(`{"findings":[{"title":"\ud800x"}]}`),
		"lone low surr":   []byte(`{"findings":[{"title":"\udc00"}]}`),
		"deep nesting":    []byte(`{"findings":` + strings.Repeat("[", 100000) + strings.Repeat("]", 100000) + `}`),
		"huge document":   []byte(`{"findings":[{"title":"` + strings.Repeat("a", 33<<20) + `"}]}`),
		"trailing nul":    []byte("{\"findings\":[]}\x00"),
		"reportable str":  []byte(`{"findings":[{"reportable":"true"}]}`),
		"findings object": []byte(`{"findings":{}}`),
		"entry array":     []byte(`{"findings":[[]]}`),
	}
	// Too many findings: count-bounded even though each is tiny.
	var sb strings.Builder
	sb.WriteString(`{"findings":[`)
	for i := 0; i < 100001; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"url":"https://h.test/r%d/1"}`, i)
	}
	sb.WriteString(`]}`)
	bad["too many findings"] = []byte(sb.String())

	for name, data := range bad {
		s := New()
		s.Add(base())
		before, _ := s.Save()
		if err := s.Load(data); err == nil {
			t.Errorf("%s: Load succeeded, want error", name)
		}
		after, _ := s.Save()
		if string(before) != string(after) {
			t.Errorf("%s: failed Load mutated store", name)
		}
	}

	// Valid surrogate pairs and literal backslash-u text
	// are not lone surrogates and still load.
	okStore := New()
	if err := okStore.Load([]byte(`{"findings":[{"title":"\ud83d\ude00 \\ud800"}]}`)); err != nil {
		t.Fatalf("valid surrogate pair rejected: %v", err)
	}

	// Error messages must not echo secret object keys.
	s := New()
	err := s.Load([]byte(`{"` + wave53Marker + `":1,"` + wave53Marker + `":2}`))
	if err == nil {
		t.Fatal("duplicate key Load should error")
	}
	if strings.Contains(err.Error(), wave53Marker) {
		t.Fatalf("Load error leaks marker key: %v", err)
	}
}

func TestWave53TemplateURLAdversarialSpellings(t *testing.T) {
	cases := map[string]string{
		`https://h.test/api\orders\123`:                                                    "https://h.test/api/orders/{id}",
		`https:\\h.test\api\orders\123`:                                                    "https://h.test/api/orders/{id}",
		"ws://h.test:80/api/orders/123":                                                    "ws://h.test/api/orders/{id}",
		"wss://h.test:443/api/orders/123":                                                  "wss://h.test/api/orders/{id}",
		"ftp://h.test:21/api/orders/123":                                                   "ftp://h.test/api/orders/{id}",
		"https://h%2etest/api/orders/123":                                                  "https://h.test/api/orders/{id}",
		"https://h.test/api/orders/0xdeadbeef99":                                           "https://h.test/api/orders/{id}",
		"https://h.test/archive/2026-12-17":                                                "https://h.test/archive/{id}",
		"https://h.test/api/users/:userId":                                                 "https://h.test/api/users/{id}",
		"https://h.test/api/users/{userId}":                                                "https://h.test/api/users/{id}",
		"https://h.test/api/users/[id]":                                                    "https://h.test/api/users/{id}",
		"https://h.test/api/users/<int:user_id>":                                           "https://h.test/api/users/{id}",
		"https://h.test/api/sessions/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart==": "https://h.test/api/sessions/{id}",
		"\ufeff https://h.test/api/orders/123 ":                                            "https://h.test/api/orders/{id}",
		"https://h.test/api/orders/123?token=x#y":                                          "https://h.test/api/orders/{id}",
		"https://h.test/api/orders/%3Fapi_key%3Dsupersecretvalue":                          "https://h.test/api/orders",
		"https://h.test/api/orders/api_key%0A=supersecretvalue":                            "https://h.test/api/orders/api_key =[redacted]",
		// Route vocabulary guards stay.
		"https://h.test/api/v2/oauth2/token":     "https://h.test/api/v2/oauth2/token",
		"https://h.test/files/annual-report.pdf": "https://h.test/files/annual-report.pdf",
		"https://h.test/api/users/profile":       "https://h.test/api/users/profile",
	}
	for in, want := range cases {
		if got := TemplateURL(in); got != want {
			t.Errorf("TemplateURL(%q) = %q, want %q", in, got, want)
		}
	}
	// Invalid-port spelling keeps host, drops credentials.
	got := TemplateURL("https://bob:hunter2@h.test:badport/api/orders/123")
	if strings.Contains(got, "hunter2") || !strings.HasPrefix(got, "https://h.test") ||
		!strings.HasSuffix(got, "/api/orders/{id}") {
		t.Fatalf("invalid-port template = %q", got)
	}
}

func TestWave53DeterminismBoundaryAndHugeTitle(t *testing.T) {
	// Insertion order does not change serialisation.
	mk := func(order []int) *Store {
		s := New()
		for _, i := range order {
			f := base()
			f.URL = fmt.Sprintf("https://api.example.com/api/resource%d/1", i)
			f.Title = fmt.Sprintf("finding %d", i)
			s.Add(f)
		}
		return s
	}
	fwd := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	rev := []int{9, 8, 7, 6, 5, 4, 3, 2, 1, 0}
	d1, _ := mk(fwd).Save()
	d2, _ := mk(rev).Save()
	if string(d1) != string(d2) {
		t.Fatal("Save depends on insertion order")
	}
	// Duplicate entries in a loaded document: first wins.
	dup := `{"findings":[` +
		`{"title":"first","class":"bola-read","owner_label":"victim","accessed_as":"attacker","method":"GET","url":"https://h.test/api/orders/1","marker_sha256":"aaaa","reportable":true},` +
		`{"title":"second","class":"bola-read","owner_label":"victim","accessed_as":"attacker","method":"GET","url":"https://h.test/api/orders/2","marker_sha256":"bbbb","reportable":false}]}`
	s := New()
	if err := s.Load([]byte(dup)); err != nil {
		t.Fatal(err)
	}
	if s.Len() != 1 || s.All()[0].Title != "first" {
		t.Fatalf("Load duplicate first-wins broken: %+v", s.All())
	}

	// Huge title is bounded at rest; a marker inside it is
	// still redacted, and identity round-trips.
	h := base()
	h.Title = strings.Repeat("x", 1<<20) + wave53Marker
	st := New()
	st.Add(h)
	stored := st.All()[0]
	if len(stored.Title) > 8192+32 {
		t.Fatalf("stored title unbounded: %d bytes", len(stored.Title))
	}
	if strings.Contains(stored.Title, wave53Marker) {
		t.Fatal("huge title leaks marker")
	}

	// Invalid UTF-8 / control / bidi bytes in identity fields
	// sanitise deterministically and dedupe after reload
	// instead of collapsing or resurrecting.
	w := base()
	w.OwnerLabel = "vic\xfftim\x1b[31m\u202e"
	w.Title = "bad\x00title\nforged log line"
	st2 := New()
	st2.Add(w)
	if Fingerprint(st2.All()[0]) != Fingerprint(w) {
		t.Fatal("sanitised identity fingerprint differs from original")
	}
	data, _ := st2.Save()
	loaded := New()
	if err := loaded.Load(data); err != nil {
		t.Fatal(err)
	}
	if loaded.Add(w) || loaded.Len() != 1 {
		t.Fatal("invalid-utf8/control identity resurrected after reload")
	}
	if strings.ContainsAny(loaded.All()[0].Title, "\x00\n\x1b") {
		t.Fatalf("stored title keeps control bytes: %q", loaded.All()[0].Title)
	}
}
