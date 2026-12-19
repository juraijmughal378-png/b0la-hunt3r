package canary

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
)

// Adversarial hardening 2026-12-19. Angles not covered by the
// earlier waves: endpoint credentials that bypass the userinfo
// check when url.Parse fails or the secret rides in the query /
// fragment, Unicode space variants splitting one owner into two,
// invisible non-format runes making twin owner labels, label
// length enforced only after an unbounded marker scan, and
// registry races around a single marker.

const secret20261219 = "PASSSECRET20261219"

func TestHardening20261219EndpointCredentialsNeverStored(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	// Every shape below carries a credential in a field that is
	// printed in cleanup lists and reports. Several make
	// url.Parse fail (leading space, method prefix, bad escape),
	// which used to skip the userinfo check entirely; the rest
	// hide the secret in query/fragment/path parameters, which
	// were never checked at all.
	for _, endpoint := range []string{
		" https://user:" + secret20261219 + "@app.example.test/x",
		"GET https://user:" + secret20261219 + "@app.example.test/x",
		"https://user:" + secret20261219 + "@app.example.test/%zz",
		`https:\\user:` + secret20261219 + `@app.example.test/x`,
		"//user:" + secret20261219 + "@app.example.test/x",
		"https://app.example.test/x?api_key=" + secret20261219,
		"https://app.example.test/x?next=/home&access_token=" + secret20261219,
		"https://app.example.test/x#access_token=" + secret20261219 + "&token_type=bearer",
		"https://app.example.test/x?API_KEY=" + secret20261219,
		"https://app.example.test/x?api%5fkey=" + secret20261219,
		"https://app.example.test/x;jsessionid=" + secret20261219,
		"GET https://app.example.test/x?password=" + secret20261219,
		"https://app.example.test/x?auth_token=" + secret20261219,
		"https://app.example.test/x?x-api-key=" + secret20261219,
	} {
		err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "alice",
			ObjectID: "1", SourceEndpoint: endpoint})
		if err == nil {
			t.Errorf("Register(endpoint %q) accepted credential-bearing endpoint", endpoint)
			continue
		}
		if strings.Contains(err.Error(), secret20261219) {
			t.Errorf("error leaks endpoint credential: %v", err)
		}
	}
	// Refused writes never mutated the stored record.
	if got, _ := r.Lookup(c.Marker); got.ObjectID != "" || got.SourceEndpoint != "" {
		t.Fatalf("refused register mutated record: %+v", got)
	}
	// Benign shapes stay accepted: no false positives on an @ in
	// the path, lookalike query keys, a method prefix without
	// credentials, or an id template.
	for _, endpoint := range []string{
		"/api/notes/note-1",
		"https://app.example.test/api/users/alice@example.test/notes",
		"https://app.example.test/api/notes/1?page=2&sort=token_count&monkey=banana",
		"GET https://app.example.test/api/notes/1",
		"https://app.example.test/api/notes/{id}",
	} {
		if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "alice",
			ObjectID: "1", SourceEndpoint: endpoint}); err != nil {
			t.Errorf("Register(endpoint %q) refused benign endpoint: %v", endpoint, err)
		}
	}
}

func TestHardening20261219OwnerUnicodeSpaceFolding(t *testing.T) {
	r := NewRegistry()
	// U+2003 EM SPACE is a space separator like NBSP; it used to
	// survive normalisation, splitting one owner into two.
	c, err := r.MintFor("alice\u2003bob")
	if err != nil {
		t.Fatal(err)
	}
	if c.OwnerLabel != "alice bob" {
		t.Fatalf("owner label %q, want folded to %q", c.OwnerLabel, "alice bob")
	}
	// Every Zs spelling of the same owner is the same owner.
	for _, spelling := range []string{
		"alice bob", "alice\u3000bob", "alice\u202fbob",
		"alice\u1680bob", "alice\u205fbob", "alice\u2007\u2007bob",
	} {
		if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: spelling, ObjectID: "1"}); err != nil {
			t.Errorf("same owner spelled %q refused: %v", spelling, err)
		}
		if got := r.ForOwner(spelling); len(got) != 1 {
			t.Errorf("ForOwner(%q) = %v, want the one canary", spelling, got)
		}
	}
}

func TestHardening20261219InvisibleTwinLabelsRejected(t *testing.T) {
	r := NewRegistry()
	// None of these is a control or format character, so they
	// slipped past checkLabel, yet each renders invisibly (or as
	// blank) and makes a visually identical twin owner label.
	for _, owner := range []string{
		"alice\ufe0f", // variation selector-16
		"alice\u034f", // combining grapheme joiner
		"alice\u3164", // Hangul filler
		"alice\u2800", // Braille pattern blank
		"alice\uffa0", // halfwidth Hangul filler
		"alice\u115f", // Hangul choseong filler
	} {
		if _, err := r.MintFor(owner); err == nil {
			t.Errorf("MintFor(owner %q) accepted invisible twin label", owner)
		}
	}
	if r.Len() != 0 {
		t.Fatalf("rejected labels stored: %d", r.Len())
	}
}

func TestHardening20261219LabelLengthCheckedBeforeMarkerScan(t *testing.T) {
	r := NewRegistry()
	m, _ := Mint()
	// The length bound must be enforced before scanning the
	// (unbounded) value for markers: a huge label must be
	// refused for length, not processed first. Error precedence
	// is the observable proxy for that ordering.
	huge := m + strings.Repeat("a", 100000)
	err := r.Register(Canary{Marker: m, OwnerLabel: huge})
	if err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("huge owner label error = %v, want too-long refusal", err)
	}
	if strings.Contains(err.Error(), m) {
		t.Fatalf("error leaks raw marker: %v", err)
	}
}

func TestHardening20261219MintEntropyShape(t *testing.T) {
	const n = 1000
	seen := make(map[string]bool, n)
	perPosition := make([]map[byte]bool, MarkerEntropyBytes*2)
	for i := range perPosition {
		perPosition[i] = map[byte]bool{}
	}
	digits := map[byte]bool{}
	for i := 0; i < n; i++ {
		m, err := Mint()
		if err != nil {
			t.Fatal(err)
		}
		if !Valid(m) || len(m) != len(MarkerPrefix)+MarkerEntropyBytes*2 {
			t.Fatalf("minted marker shape wrong: %q", m)
		}
		if seen[m] {
			t.Fatalf("duplicate marker minted: %s", Hash(m))
		}
		seen[m] = true
		for pos, b := range []byte(m[len(MarkerPrefix):]) {
			perPosition[pos][b] = true
			digits[b] = true
		}
	}
	// Every hex position actually varies and the full hex
	// alphabet appears: a stuck or truncated entropy source
	// would show up here long before a collision did.
	for pos, values := range perPosition {
		if len(values) < 8 {
			t.Fatalf("hex position %d took only %d values in %d mints", pos, len(values), n)
		}
	}
	if len(digits) != 16 {
		t.Fatalf("minted hex digits = %d distinct, want 16", len(digits))
	}
}

func TestHardening20261219ValidMutationsAndHash(t *testing.T) {
	m, _ := Mint()
	rest := m[len(MarkerPrefix):]
	mutations := []string{
		MarkerPrefix + rest[:31] + "g",         // non-hex tail
		"b0la-canary" + rest,                   // missing separator
		"b0la_canary-" + rest,                  // wrong separator
		MarkerPrefix + rest + "\x00",           // embedded NUL suffix
		MarkerPrefix + "\x00" + rest[1:],       // embedded NUL inside
		MarkerPrefix + strings.Repeat("ａ", 32), // fullwidth hex
		MarkerPrefix + rest[:16] + " " + rest[17:],
	}
	// Uppercasing one hex letter must break validity; find one.
	for i, b := range []byte(rest) {
		if 'a' <= b && b <= 'f' {
			mutations = append(mutations,
				MarkerPrefix+rest[:i]+strings.ToUpper(string(b))+rest[i+1:])
			break
		}
	}
	for _, s := range mutations {
		if Valid(s) {
			t.Errorf("Valid(%q) = true, want false", s)
		}
	}
	// Hash is exactly SHA-256 of the marker string, and a
	// one-nibble change changes it completely.
	sum := sha256.Sum256([]byte(m))
	if Hash(m) != hex.EncodeToString(sum[:]) {
		t.Fatal("Hash is not SHA-256 of the marker")
	}
	flipped := m[:len(m)-1] + "0"
	if flipped == m {
		flipped = m[:len(m)-1] + "1"
	}
	if Hash(flipped) == Hash(m) || strings.Contains(Hash(m), rest) {
		t.Fatal("Hash insensitive to marker change or embeds the marker")
	}
}

func TestHardening20261219FindMarkersAdversarialBodies(t *testing.T) {
	a, _ := Mint()
	b, _ := Mint()
	// Adjacent markers, invalid UTF-8 around them, and a marker
	// buried after a flood of bare prefixes.
	if got := FindMarkers(a + b); len(got) != 2 {
		t.Fatalf("adjacent markers = %v, want 2", got)
	}
	if got := FindMarkers("\xff\xfe" + a + "\x80"); len(got) != 1 || got[0] != a {
		t.Fatalf("marker in invalid UTF-8 = %v", got)
	}
	flood := strings.Repeat(MarkerPrefix, 100000)
	if got := FindMarkers(flood); len(got) != 0 {
		t.Fatalf("prefix flood matched %v", got)
	}
	if got := FindMarkers(flood + a); len(got) != 1 || got[0] != a {
		t.Fatalf("marker after prefix flood = %v", got)
	}
	// A marker whose tail is overwritten by the next prefix is
	// not present and must not be hallucinated.
	if got := FindMarkers(a[:len(a)-4] + MarkerPrefix + strings.Repeat("a", 32)); len(got) != 1 ||
		got[0] != MarkerPrefix+strings.Repeat("a", 32) {
		t.Fatalf("overwritten-tail body = %v", got)
	}
}

func TestHardening20261219ErrorsNeverLeakRawMarkerAnywhere(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	// Raw marker smuggled in any label field: refused, and the
	// error carries no part of it.
	for _, bad := range []Canary{
		{Marker: c.Marker, OwnerLabel: "alice", ObjectID: "note-" + c.Marker},
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/" + c.Marker},
	} {
		err := r.Register(bad)
		if err == nil || strings.Contains(err.Error(), c.Marker) {
			t.Fatalf("Register(%+v) err = %v, want refusal without raw marker", bad, err)
		}
	}
	if _, err := r.MintFor(c.Marker); err == nil || strings.Contains(err.Error(), c.Marker) {
		t.Fatalf("MintFor(raw marker as owner) err = %v", err)
	}
	// Invalid-marker errors wrap ErrInvalidMarker and name only
	// the hash of the supplied value.
	nearValid := c.Marker[:len(c.Marker)-1] + "g"
	err = r.Register(Canary{Marker: nearValid, OwnerLabel: "alice"})
	if !errors.Is(err, ErrInvalidMarker) {
		t.Fatalf("invalid marker err = %v, want ErrInvalidMarker", err)
	}
	if strings.Contains(err.Error(), nearValid) || !strings.Contains(err.Error(), Hash(nearValid)) {
		t.Fatalf("invalid marker err leaks or omits hash: %v", err)
	}
}

func TestHardening20261219ConcurrentSameMarkerOneOwnerWins(t *testing.T) {
	r := NewRegistry()
	m, _ := Mint()
	const workers = 32
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			owner := "alice"
			if w%2 == 1 {
				owner = "bob"
			}
			errs[w] = r.Register(Canary{Marker: m, OwnerLabel: owner})
		}(w)
	}
	wg.Wait()
	owner, ok := r.OwnerOf(m)
	if !ok || r.Len() != 1 {
		t.Fatalf("OwnerOf = %q,%v Len=%d", owner, ok, r.Len())
	}
	// Exactly the winning owner's registrations succeeded; the
	// marker never flip-flopped between owners.
	for w, err := range errs {
		wantOK := (w%2 == 0) == (owner == "alice")
		if wantOK && err != nil {
			t.Fatalf("worker %d (winning owner) refused: %v", w, err)
		}
		if !wantOK && err == nil {
			t.Fatalf("worker %d (losing owner) accepted", w)
		}
	}
}

func TestHardening20261219ConcurrentPartialBindingsBothSurvive(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				var rec Canary
				if w%2 == 0 {
					rec = Canary{Marker: c.Marker, OwnerLabel: "alice", ObjectID: "note-1"}
				} else {
					rec = Canary{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/notes/note-1"}
				}
				if err := r.Register(rec); err != nil {
					t.Error(err)
					return
				}
				_, _ = r.Lookup(c.Marker)
			}
		}(w)
	}
	wg.Wait()
	got, _ := r.Lookup(c.Marker)
	if got.ObjectID != "note-1" || got.SourceEndpoint != "/api/notes/note-1" {
		t.Fatalf("concurrent partial updates lost a binding half: %+v", got)
	}
}

func TestHardening20261219SnapshotIsolationAndConcurrentRemove(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	// Mutating returned snapshots must not reach into the
	// registry.
	all := r.All()
	all[0].OwnerLabel = "mallory"
	mine := r.ForOwner("alice")
	mine[0].ObjectID = "forged"
	one, _ := r.Lookup(c.Marker)
	one.OwnerLabel = "mallory"
	if owner, _ := r.OwnerOf(c.Marker); owner != "alice" {
		t.Fatalf("snapshot mutation reached registry: owner %q", owner)
	}
	if got, _ := r.Lookup(c.Marker); got.ObjectID != "" {
		t.Fatalf("snapshot mutation reached registry: %+v", got)
	}
	// Concurrent Remove of one marker: exactly one caller wins.
	const workers = 16
	results := make([]bool, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			results[w] = r.Remove(c.Marker)
		}(w)
	}
	wg.Wait()
	wins := 0
	for _, won := range results {
		if won {
			wins++
		}
	}
	if wins != 1 || r.Len() != 0 {
		t.Fatalf("concurrent Remove wins = %d, Len = %d", wins, r.Len())
	}
}

func TestHardening20261219ZeroValueConcurrentFirstUse(t *testing.T) {
	var r Registry // zero value: map initialised lazily under lock
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				c, err := r.MintFor("alice")
				if err != nil {
					t.Error(err)
					return
				}
				_ = r.All()
				_ = r.ForOwner("alice")
				_, _ = r.OwnerOf(c.Marker)
				r.Remove(c.Marker)
			}
		}()
	}
	wg.Wait()
	if r.Len() != 0 {
		t.Fatalf("Len = %d after removing all", r.Len())
	}
}
