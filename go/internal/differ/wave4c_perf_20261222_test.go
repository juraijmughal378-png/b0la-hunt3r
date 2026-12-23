package differ

import (
	"math/rand"
	"strings"
	"testing"
)

// Wave 4C hot-path optimisation guards: the ASCII snakeKey
// fast path and the secretShapedKey substring gates must be
// outcome-identical to the original regex algorithms.

func TestSnakeKeyASCIIEquivalence(t *testing.T) {
	fixed := []string{
		"", "_", "__", "id", "owner_id", "ownerId", "ownerID",
		"ownerIDValue", "IDValue", "ABc", "Aa", "aB", "ABCDef",
		"ABCdEFg", "AB1Cd", "1ABc", "xABc", "a_B", "A_Bc",
		"AB_Cd", " owner-id ", "owner__id", "_owner_id_",
		"created_at", "viewCount", "HTTPResponseCode2xx",
		"a1B2c3", "ALLCAPS", "camelCASEEnding", "z9Y8x",
		"ｏｗｎｅｒ＿ｉｄ", "own\u200berId", "caféId", "userÜname",
		"connect.sid", "PHPSESSID", "x-amz-date", "a.b.c",
	}
	for _, key := range fixed {
		if got, want := snakeKey(key), snakeKeySlow(key); got != want {
			t.Errorf("snakeKey(%q) = %q, slow = %q", key, got, want)
		}
	}
	// Generated ASCII keys over the alphabet that exercises
	// camel/acronym/digit/separator boundaries.
	rng := rand.New(rand.NewSource(20261222))
	alphabet := []byte("abcXYZ019_-. ")
	for n := 0; n < 20000; n++ {
		buf := make([]byte, rng.Intn(16))
		for i := range buf {
			buf[i] = alphabet[rng.Intn(len(alphabet))]
		}
		key := string(buf)
		if got, want := snakeKey(key), snakeKeySlow(key); got != want {
			t.Fatalf("snakeKey(%q) = %q, slow = %q", key, got, want)
		}
	}
}

// secretShapedKeyReference is the ungated original.
func secretShapedKeyReference(key string) bool {
	trimmed := strings.TrimSpace(key)
	return (len(trimmed) >= 32 && longHexRe.MatchString(trimmed)) ||
		(mayContainProviderToken(key) && providerTokenRe.MatchString(key)) ||
		(strings.Contains(trimmed, ".") && looksLikeJWT(trimmed)) ||
		textJWTRe.MatchString(key) ||
		(strings.ContainsAny(key, "=:") && secretKeyRe.MatchString(key)) ||
		bearerRe.MatchString(key) ||
		authHeaderRe.MatchString(key) ||
		authGenericRe.MatchString(key) ||
		(strings.Contains(key, "PRIVATE KEY") &&
			(pemPrivateKeyRe.MatchString(key) ||
				pemPrivateKeyOpenRe.MatchString(key))) ||
		(strings.Contains(key, "<") &&
			xmlSecretElementRe.MatchString(key)) ||
		longCodeQueryRe.MatchString(key) ||
		userinfoRe.MatchString(key) ||
		userinfoRelRe.MatchString(key) ||
		htmlNameValueRe.MatchString(key) ||
		htmlValueNameRe.MatchString(key)
}

func TestSecretShapedKeyGateEquivalence(t *testing.T) {
	keys := []string{
		"id", "title", "created_at", "password", "token_type",
		"connect.sid", "a.b", "Bearer abcdefghij",
		"BEARER abcdefghij", "Basic dXNlcjpwYXNz",
		"baſic dXNlcjpwYXNz", // ſ folds to s under (?i)
		"Authorization: Bearer abcdefghij",
		"AUTHORIZATION=CustomScheme abcdefghijklmnop",
		"authorization: token abcdefghij",
		"https://user:pass@example.com/x",
		"//user:pass@example.com/x",
		`name="csrf_token" value="abc123"`,
		`value="abc123" name="csrf_token"`,
		`NAME="api_key" CONTENT="abc123"`,
		"?code=abcdefghijklmnop1234",
		"&state=abcdefghijklmnop1234",
		"ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxIn0.signature",
		"0123456789abcdef0123456789abcdef",
		"gh" + "p_0123456789abcdefghij0123456789abcd",
		"xo" + "xb-1234567890ab",
		"ya" + "29.abcdefghij",
		"<password>hunter2</password>",
		"-----BEGIN " + "PRIVATE KEY-----abc",
		"api_key=abcdefghijklmnop",
		"note", "basic", "bearer", "name", "value",
		"user@example.com", "a=b", "x?y", "plain",
	}
	for _, key := range keys {
		if got, want := secretShapedKey(key), secretShapedKeyReference(key); got != want {
			t.Errorf("secretShapedKey(%q) = %v, ungated = %v", key, got, want)
		}
	}
}

var benchSnakeSink string

func BenchmarkSnakeKeyAlreadySnake(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchSnakeSink = snakeKey("created_at")
	}
}

func BenchmarkSnakeKeyCamel(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		benchSnakeSink = snakeKey("ownerIDValue")
	}
}
