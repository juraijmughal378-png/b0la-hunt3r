package apikeyleak

// Hardening wave 48: generic encoded spellings (percent /
// unicode / hex / HTML-entity escapes of any character,
// not only underscore), split/concatenated values,
// identity case/control aggregation, endpoint segments
// carrying an exact provider shape (canonicalisation
// lowercases them, so case-sensitive shape checks miss
// and print them), buried placeholder fragments,
// symbol-bearing labelled secrets, PEM ownership when
// the material rides behind literal \n escapes or is
// absent, and bounded output for huge fields. All key
// shapes are built at runtime (secret-scanning lesson).

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	w48AWS    = "AKIA" + strings.Repeat("M", 16)
	w48Google = "AIza" + strings.Repeat("M", 35)
	w48GitHub = "ghp_" + strings.Repeat("M", 36)
	w48Label  = "Mn8Bv7Cx6Za5Lk4Jh3Gf2Ds1"
)

func w48NoLeak(t *testing.T, entries []Entry, secrets ...string) {
	t.Helper()
	if len(entries) == 0 {
		t.Fatalf("no entries; leak check would be vacuous")
	}
	hNoValueAnywhere(t, entries, secrets...)
	for _, e := range entries {
		if strings.ContainsAny(e.Detail()+e.Endpoint, "\n\r\x1b\x00") {
			t.Fatalf("control character in output: %q / %q", e.Endpoint, e.Detail())
		}
	}
}

// Encoded spellings a JSON / URL / HTML parser decodes
// before use are the same credential, whichever
// character was escaped — not only the underscore.
func TestWave48EncodedAndSplitSpellings(t *testing.T) {
	for name, tc := range map[string]struct{ body, pattern string }{
		"percent hyphen openai":  {`{"k":"sk%2D` + strings.Repeat("M9", 12) + `"}`, PatternOpenAISecret},
		"percent hyphen gitlab":  {`{"k":"glpat%2D` + strings.Repeat("M9", 12) + `"}`, PatternGitLabToken},
		"percent equals label":   {`api_key%3D` + w48Label, PatternLabelledSecret},
		"percent quoted label":   {`%22api_key%22%3A%22` + w48Label + `%22`, PatternLabelledSecret},
		"unicode hyphen label":   {`{"api\u002dkey":"` + w48Label + `"}`, PatternLabelledSecret},
		"unicode quoted label":   {`{\u0022api_key\u0022\u003a\u0022` + w48Label + `\u0022}`, PatternLabelledSecret},
		"unicode hyphen openai":  {`{"k":"sk\u002d` + strings.Repeat("M9", 12) + `"}`, PatternOpenAISecret},
		"hex escape prefix":      {`{"k":"ghp\x5f` + strings.Repeat("M", 36) + `"}`, PatternGitHubToken},
		"html entity underscore": {`{"api&#95;key":"` + w48Label + `"}`, PatternLabelledSecret},
		"html entity hex equals": {`api_key&#x3d;` + w48Label, PatternLabelledSecret},
		"double percent prefix":  {`{"k":"sk%255Flive%255F` + strings.Repeat("M", 20) + `"}`, PatternStripeLiveSecret},
		"split concat provider":  {`{"k":"ghp_" + "` + strings.Repeat("M", 36) + `"}`, PatternGitHubToken},
		"split concat label":     {`{"api_key":"Mn8Bv7Cx6" + "Za5Lk4Jh3Gf2Ds1"}`, PatternLabelledSecret},
		"zero width in prefix":   {"{\"k\":\"ghp_\u200b" + strings.Repeat("M", 36) + "\"}", PatternGitHubToken},
	} {
		t.Run(name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "GET", "https://api.example.test/settings", 200, "", tc.body),
			})
			if len(entries) != 1 || entries[0].Pattern != tc.pattern {
				t.Fatalf("%s: entries = %+v, want one %s", name, entries, tc.pattern)
			}
			w48NoLeak(t, entries, w48Label, w48GitHub)
		})
	}

	// Ownership compares the decoded value: a key sent
	// percent-encoded letter by letter and later served
	// plain is the same value.
	encoded := "ghp_" + strings.Repeat("%4D", 36) // %4D = 'M'
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/data?k="+encoded, 200, "", `{}`),
		ex("bob", "GET", "https://api.example.test/keys", 200, "",
			`{"k":"`+w48GitHub+`"}`),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 {
		t.Fatalf("encoded-send/plain-serve not cross-identity: %+v", entries)
	}
	w48NoLeak(t, entries, w48GitHub)
}

// Identity labels differing only by case or by trailing
// control/comma junk are one identity for ownership and
// grouping; a key-shaped identity label (exact, glued,
// or lowercased) is never printed.
func TestWave48IdentityCaseControlAndKeyLabels(t *testing.T) {
	// Case variant of the sender is an own echo, not a
	// loud cross-identity serve.
	entries := Analyze([]models.Exchange{
		ex("Alice", "POST", "https://api.example.test/keys", 200,
			`{"api_key":"`+w48AWS+`"}`, ""),
		ex("alice", "GET", "https://api.example.test/keys", 200,
			"", `{"k":"`+w48AWS+`"}`),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 0 ||
		hVerdicts(entries)[VerdictOwnKeyEcho] != 1 {
		t.Fatalf("case-variant sender = %+v, want own echo only", entries)
	}

	// Same recipient in two cases, no sender: one
	// identity served twice is not public exposure.
	entries = Analyze([]models.Exchange{
		ex("ALICE", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+w48AWS+`"}`),
		ex("alice", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+w48AWS+`"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictResponseBody ||
		len(entries[0].Identities) != 1 || entries[0].Hits != 2 {
		t.Fatalf("case-variant recipient = %+v", entries)
	}

	// Control/comma junk after the label neither splits
	// the identity nor injects into Detail; padded,
	// case-varied methods aggregate with the plain form.
	entries = Analyze([]models.Exchange{
		ex("alice\x1b[31m,bob", " get\x00post ", "https://api.example.test/config", 200, "",
			`{"k":"`+w48AWS+`"}`),
		ex("alice", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+w48AWS+`"}`),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 1 {
		t.Fatalf("junk-suffixed identity/method = %+v, want one GET group", entries)
	}
	w48NoLeak(t, entries, w48AWS)
	if strings.Contains(entries[0].Detail(), "bob") {
		t.Fatalf("identity junk injected into detail: %q", entries[0].Detail())
	}

	// Key-shaped identity labels are never printed:
	// glued to a prefix, lowercased, or a webhook shape.
	for _, label := range []string{
		"x" + w48AWS,
		strings.ToLower(w48AWS),
		"x" + "whsec_" + strings.Repeat("M", 20),
	} {
		entries = Analyze([]models.Exchange{
			ex(label, "GET", "https://api.example.test/other", 200, "",
				`{"k":"`+w48Google+`"}`),
		})
		w48NoLeak(t, entries, w48AWS, w48Google,
			"whsec_"+strings.Repeat("M", 20))
	}
}

// A key riding in the endpoint itself must never print,
// including an exact provider shape as a whole segment
// (canonicalisation lowercases it before the shape
// check), glued webhook/runner/app shapes, a
// percent-encoded host, or control characters decoded
// from the path.
func TestWave48EndpointNeverPrintsKey(t *testing.T) {
	whsec := "whsec_" + strings.Repeat("M", 20)
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/keys/"+w48AWS+"/use", 200, "",
			`{"k":"`+w48Google+`"}`),
		ex("alice", "GET", "https://api.example.test/keys/"+w48Google, 200, "",
			`{"k":"`+w48AWS+`"}`),
		ex("alice", "GET", "https://api.example.test/keys/x"+whsec, 200, "",
			`{"k":"`+w48AWS+`"}`),
		ex("alice", "GET", "https://api.example.test/keys/x"+"glrt-"+strings.Repeat("M9", 12), 200, "",
			`{"k":"`+w48AWS+`"}`),
		ex("alice", "GET", "https://api.example.test/keys/x"+"xapp-"+strings.Repeat("M9", 12), 200, "",
			`{"k":"`+w48AWS+`"}`),
		ex("alice", "GET", "https://x"+whsec+".example.test/keys", 200, "",
			`{"k":"`+w48AWS+`"}`),
		ex("alice", "GET", "https://api.example.test/x%0aForged:%20yes/keys", 200, "",
			`{"k":"`+w48AWS+`"}`),
	})
	w48NoLeak(t, entries, w48AWS, w48Google, whsec,
		"glrt-"+strings.Repeat("M9", 12), "xapp-"+strings.Repeat("M9", 12))
	for _, e := range entries {
		if strings.Contains(e.Detail(), "Forged") {
			t.Fatalf("path control junk injected into detail: %q", e.Detail())
		}
	}
}

// Lookalikes stay quiet; a placeholder fragment buried
// inside an otherwise random value does not suppress
// it; symbol-bearing and versioned labelled secrets
// are still labelled secrets.
func TestWave48LookalikesAndLabelledBoundaries(t *testing.T) {
	for name, body := range map[string]string{
		"aws one short":      `{"k":"AKIA` + strings.Repeat("M", 15) + `"}`,
		"github one short":   `{"k":"ghp_` + strings.Repeat("M", 35) + `"}`,
		"google one short":   `{"k":"AIza` + strings.Repeat("M", 34) + `"}`,
		"stripe live short":  `{"k":"sk_live_` + strings.Repeat("M", 15) + `"}`,
		"label one short":    `{"api_key":"` + strings.Repeat("M9", 7) + `M"}`,
		"api key id field":   `{"api_key_id":"` + w48Label + `"}`,
		"token expiry field": `{"access_token_expiry":"` + w48Label + `"}`,
		"placeholder prefix": `{"api_key":"example-` + w48Label + `"}`,
		"placeholder suffix": `{"api_key":"` + w48Label + `-redacted"}`,
		"your key buried":    `{"api_key":"insert-your-key-here-123456"}`,
	} {
		t.Run("quiet/"+name, func(t *testing.T) {
			if entries := Analyze([]models.Exchange{
				ex("alice", "GET", "https://api.example.test/x", 200, "", body),
			}); len(entries) != 0 {
				t.Fatalf("%s: entries = %+v, want none", name, entries)
			}
		})
	}

	for name, tc := range map[string]struct{ body, pattern string }{
		"buried example label":    {`{"api_key":"Mn8BvexampleCx6Za5Lk4Jh3"}`, PatternLabelledSecret},
		"buried dummy label":      {`{"api_key":"Mn8BvdummyCx6Za5Lk4Jh3Gf"}`, PatternLabelledSecret},
		"buried example provider": {`{"k":"AKIAEXAMPLE` + strings.Repeat("M", 9) + `"}`, PatternAWSAccessKeyID},
		"symbol secret":           {`{"api_key":"Mn8!Bv7#Cx6$Za5%Lk4^Jh3"}`, PatternLabelledSecret},
		"versioned label":         {`{"api_key_v2":"` + w48Label + `"}`, PatternLabelledSecret},
		"array index label":       {`api_key[0]=` + w48Label, PatternLabelledSecret},
	} {
		t.Run("loud/"+name, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "GET", "https://api.example.test/x", 200, "", tc.body),
			})
			if len(entries) != 1 || entries[0].Pattern != tc.pattern {
				t.Fatalf("%s: entries = %+v, want one %s", name, entries, tc.pattern)
			}
			w48NoLeak(t, entries, w48Label)
		})
	}
}

// PEM ownership compares material even behind literal
// \n escapes (the recorded-JSON spelling), a header
// with no material proves no ownership, output stays
// bounded for huge fields, and reversed input is
// byte-identical.
func TestWave48PEMDeterminismAndHugeInputs(t *testing.T) {
	pemA := `-----BEGIN PRIVATE KEY-----\n` + strings.Repeat("QUJD", 16) +
		`\n-----END PRIVATE KEY-----`
	pemB := `-----BEGIN PRIVATE KEY-----\n` + strings.Repeat("REVG", 16) +
		`\n-----END PRIVATE KEY-----`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200, pemA, ""),
		ex("bob", "GET", "https://api.example.test/keys", 200, "", pemB),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 0 {
		t.Fatalf("different PEMs behind literal \\n reported cross-identity: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200, pemA, ""),
		ex("bob", "GET", "https://api.example.test/keys", 200, "", pemA),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 1 {
		t.Fatalf("same PEM behind literal \\n not cross-identity: %+v", entries)
	}
	w48NoLeak(t, entries, strings.Repeat("QUJD", 16))

	// Header-only PEMs share a header, not a key: no
	// ownership verdict may be fabricated from them.
	header := "-----BEGIN PRIVATE KEY-----"
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200, header, ""),
		ex("bob", "GET", "https://api.example.test/keys", 200, "", header),
	})
	if hVerdicts(entries)[VerdictCrossIdentityServed] != 0 {
		t.Fatalf("header-only PEMs reported cross-identity: %+v", entries)
	}

	// Huge identity / method / segment / body: still
	// inventoried, output bounded, no value printed,
	// reversed input identical.
	huge := []models.Exchange{
		ex(strings.Repeat("a", 100000), strings.Repeat("G", 100000),
			"https://api.example.test/"+strings.Repeat("segment", 20000),
			200, "", strings.Repeat("benign ", 50000)+`{"k":"`+w48AWS+`"}`),
		ex("bob", "GET", "https://api.example.test/keys", 200, "",
			`{"k":"`+w48AWS+`"}`),
	}
	first := Analyze(huge)
	w48NoLeak(t, first, w48AWS)
	for _, e := range first {
		if len(e.Detail()) > 2000 || len(e.Endpoint) > 2000 {
			t.Fatalf("unbounded output: endpoint %d detail %d chars",
				len(e.Endpoint), len(e.Detail()))
		}
	}
	reversed := []models.Exchange{huge[1], huge[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input changed output:\n%+v\nvs\n%+v", got, first)
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("empty input = %+v", got)
	}
	// Malformed URL still inventories the body key on a
	// safe template.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "://bad url", 200, "", `{"k":"`+w48AWS+`"}`),
	})
	if len(entries) != 1 || entries[0].Endpoint != "/" {
		t.Fatalf("malformed URL entries = %+v", entries)
	}
}
