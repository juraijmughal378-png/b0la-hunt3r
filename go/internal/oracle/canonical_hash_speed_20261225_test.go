package oracle

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Speed lane 2026-12-25: CanonicalHash output must not
// move while its allocation hotspots are optimised.
// Expected hashes below were captured from the
// pre-optimisation implementation on this corpus
// (volatile stripping, marker spellings incl. encoded,
// float formatting, HTML escapes, non-JSON bodies).
func canonicalHashCorpus() []string {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	return []string{
		`{"id":"42","title":"note","body":"` + strings.Repeat("x", 4096) +
			`","updated_at":"2026-12-15","version":3,"tags":["a","b","c"]}`,
		`{"id":"42","body":"` + marker + `"}`,
		`{"id":"42","body":"` + strings.ToUpper(marker) + `"}`,
		`{"id":"42","body":"b0la-canary%2d0123456789abcdef0123456789abcdef"}`,
		`{"id":"42","body":"` + base64.StdEncoding.EncodeToString([]byte(marker)) + `"}`,
		`{"id":"42","body":"` + base64.RawURLEncoding.EncodeToString([]byte("xx"+marker+"yy")) + `"}`,
		`{"id":"42","body":"` + hex.EncodeToString([]byte(marker)) + `"}`,
		`{"a":{"updatedAt":1,"keep":2},"b":[{"etag":"x","v":1},{"timestamp":9,"v":2}],"version":3}`,
		`{"n":1e21,"m":1e-7,"o":0.1,"p":-0,"q":123456789012345678,"r":1.5e300,"s":5e-324}`,
		`{"s":"<tag> & \"quoted\" \\ tab\t nl\n unié \u2028 \u2029"}`,
		`{"dup":1,"dup":2}`,
		`[1,"two",true,false,null,{"k":[]},[]]`,
		`{"empty":"","obj":{},"arr":[]}`,
		`"just a string"`,
		`42`,
		`null`,
		``,
		`not json at all ` + marker,
		"binary \xff\xfe body " + strings.ToUpper(marker),
		`{"deep":` + strings.Repeat(`{"a":`, 50) + `1` + strings.Repeat(`}`, 50) + `}`,
		`{"trailing":1} garbage`,
		`{"big":"` + strings.Repeat("Ab3-_+/=", 500) + `"}`,
		`{"UPDATED_AT":1,"Updated-At":2,"keep":3,"response_time_ms":4,"x-custom":5}`,
	}
}

func TestCanonicalHashSpeedCorpusUnchanged(t *testing.T) {
	want := []string{
		"9f5aca061f9218180138c691f25f2775048551eecdd0701977e03808e0554447",
		"0514d3380638f00db7c3a1fd200bb0fc09b5a34ce230acb70095853a0008fa87",
		"0514d3380638f00db7c3a1fd200bb0fc09b5a34ce230acb70095853a0008fa87",
		"0514d3380638f00db7c3a1fd200bb0fc09b5a34ce230acb70095853a0008fa87",
		"0514d3380638f00db7c3a1fd200bb0fc09b5a34ce230acb70095853a0008fa87",
		"0514d3380638f00db7c3a1fd200bb0fc09b5a34ce230acb70095853a0008fa87",
		"0514d3380638f00db7c3a1fd200bb0fc09b5a34ce230acb70095853a0008fa87",
		"ac0e4c9cd5186f408b06c09ffb90dafe374f91cc8ce3522f35b410b26732414c",
		"b0cf750f09a78f28cd2f4e3359446d441176983766276927c2ec499266499d99", // 2026-12-27: exact integer digits (snowflake IDs)
		"7f8e3c607ee7066b397334cfb109aa206575a8736ccb44c28d1da75c88b06c28",
		"7f97c657f32212181a40cd227f5739072174f5406c6ee02f2f9bf461ab68ee49", // 2026-12-29: duplicate-key body hashes raw, first value no longer erased
		"f04ee8fa303bdd2d419ddfb0e454cb95a13d7e64ccd88ee3e475e1713dfa5961",
		"3cc814b587d11b7b7efc289d9f7094bed9191ff31e800253442e6a09bed86355",
		"3fe01def54b1c6cd795b2ebfcbab64150f6a507bce043040c662c682eebfed1e",
		"73475cb40a568e8da8a045ced110137e159f890ac4da883b6b17dc651b3a8049",
		"74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b",
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"72e203392773bb94b4f16db90258fdbaaf055d6984cdf5d6dbe7899378ddaa3c",
		"c920083162012e490125f606ee2886fcf1e0c873653d5f0f9a7204066ce4cd4d",
		"4ebcd4beb83d004e61c0cd1c060da7d41cdfbe24a39572108d06271b3e41bd6e",
		"5668e8b11fcd862476263dfe2cc9c6cd07a2743f141673f00d7e4798ff83978d",
		"a030da5454a7cc17bd39b15029f040ca835d6ea9dbd253e006371b8298f81b0f",
		"45018b86bebee226fb65c9af16f6490e0d79b24e841adc1fb4377a79be93fc38",
	}
	corpus := canonicalHashCorpus()
	if len(want) != len(corpus) {
		for i, body := range corpus {
			t.Logf("corpus[%d] = %q", i, CanonicalHash(body))
		}
		t.Fatalf("want %d hashes, corpus %d", len(want), len(corpus))
	}
	for i, body := range corpus {
		if got := CanonicalHash(body); got != want[i] {
			t.Errorf("corpus[%d] hash = %s, want %s (body %.60q)", i, got, want[i], body)
		}
	}
}

// decodeEncodedToken must return the same distinct
// decodings as trying hex + all four base64 encodings
// + the four base32 encodings (lane H 2027-01-01 added
// base32 so proof and controls decode the same set;
// the distinct-set promise itself is unchanged).
func TestDecodeEncodedTokenDistinctSetUnchanged(t *testing.T) {
	rng := rand.New(rand.NewSource(20261225))
	alphabet := []byte("abcXYZ019+/=-_gh")
	for trial := 0; trial < 4000; trial++ {
		n := rng.Intn(90)
		tok := make([]byte, n)
		for i := range tok {
			tok[i] = alphabet[rng.Intn(len(alphabet))]
		}
		token := string(tok)
		var want [][]byte
		add := func(raw []byte) {
			for _, w := range want {
				if bytes.Equal(w, raw) {
					return
				}
			}
			want = append(want, raw)
		}
		if len(token)%2 == 0 {
			if raw, err := hex.DecodeString(token); err == nil {
				add(raw)
			}
		}
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.URLEncoding,
			base64.RawStdEncoding, base64.RawURLEncoding,
		} {
			if raw, err := enc.DecodeString(token); err == nil {
				add(raw)
			}
		}
		for _, enc := range []*base32.Encoding{
			base32.StdEncoding, base32.HexEncoding,
			base32.StdEncoding.WithPadding(base32.NoPadding),
			base32.HexEncoding.WithPadding(base32.NoPadding),
		} {
			if raw, err := enc.DecodeString(strings.ToUpper(token)); err == nil && len(raw) > 0 {
				add(raw)
			}
		}
		got := decodeEncodedToken(token)
		if len(got) != len(want) {
			t.Fatalf("token %q: %d decodings, want %d distinct", token, len(got), len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("token %q decoding %d differs", token, i)
			}
		}
	}
}

// The fold gate must never skip a ToLower scan that
// would have found a marker, over binary/unicode noise.
func TestContainsMarkerPrefixFoldGateExact(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	pieces := []string{"x", "B", "b0la", "-CANARY-", marker, strings.ToUpper(marker),
		"\xff\xfe", "İ", "K", "é", "0", "-", "canary", "B0LA-CANARY-"}
	for trial := 0; trial < 4000; trial++ {
		var sb strings.Builder
		for i := 0; i < rng.Intn(8); i++ {
			sb.WriteString(pieces[rng.Intn(len(pieces))])
		}
		s := sb.String()
		if len(canary.FindMarkers(strings.ToLower(s))) > 0 && !containsMarkerPrefixFold(s) {
			t.Fatalf("gate false but lowered %q holds a marker", s)
		}
	}
}
