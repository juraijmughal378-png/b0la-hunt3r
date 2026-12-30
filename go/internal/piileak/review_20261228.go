package piileak

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"html"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

// Wave J review (2026-12-28).

// containerHasMaterial reports whether a container value
// carries any material scalar: an empty/masked/null-only
// container ({"password":[]}, {"password":["********"]})
// holds no secret, exactly like an empty scalar, and
// must not claim a loud secret field. Bounded like the
// walk; past the bound it conservatively reports
// material rather than scanning unboundedly.
func containerHasMaterial(v any, depth int, budget *int) bool {
	if depth > maxWalkDepth || *budget <= 0 {
		return true
	}
	*budget--
	switch t := v.(type) {
	case string:
		return !emptyOrMasked(t)
	case *jsonx.Object:
		return containerHasMaterial(
			dupFromJSONX(t.Keys, t.Values), depth, budget)
	case jsonx.Object:
		return containerHasMaterial(
			dupFromJSONX(t.Keys, t.Values), depth, budget)
	case *dupObject:
		for _, v := range t.vals {
			if containerHasMaterial(v, depth+1, budget) {
				return true
			}
		}
		return false
	case []any:
		for _, item := range t {
			if containerHasMaterial(item, depth+1, budget) {
				return true
			}
		}
		return false
	case nil:
		return false
	case bool:
		return t
	default:
		// Numbers and anything else are material.
		return true
	}
}

// identityPlaceholder renders a redacted identity with a
// hash suffix, so distinct secret/PII/long labels stay
// distinct records instead of pooling into one claimed
// identity (headerpolicy parity). The label itself never
// prints; only its hash does.
func identityPlaceholder(cleaned string) string {
	sum := sha256.Sum256([]byte(cleaned))
	return "{identity}~" + hex.EncodeToString(sum[:4])
}

// decodeEncodedText undoes bounded percent-encoding and
// HTML-entity layers, so an encoded spelling judges and
// redacts like the plain one: alice%2540example.test and
// alice&#64;example.test carry the same address.
func decodeEncodedText(s string) string {
	for i := 0; i < 3; i++ {
		next := s
		if strings.Contains(next, "%") {
			if decoded, err := url.PathUnescape(next); err == nil {
				next = decoded
			}
		}
		if strings.Contains(next, "&") {
			next = html.UnescapeString(next)
		}
		if next == s {
			return s
		}
		s = next
	}
	return s
}

// valueShape classifies a value directly, or through a
// whole-value base64/hex encoding layer: an encoded
// address/card under a generic field is the same data
// once decoded, and only an exact decoded shape match
// counts, so ordinary encoded text stays quiet.
func valueShape(value string) (string, bool) {
	if shape, loud := classifyValue(value); shape != "" {
		return shape, loud
	}
	v := strings.TrimSpace(value)
	for layer := 0; layer < 2; layer++ {
		decoded, ok := decodeWholeValue(v)
		if !ok {
			return "", false
		}
		if shape, loud := classifyValue(decoded); shape != "" {
			return shape, loud
		}
		v = strings.TrimSpace(decoded)
	}
	return "", false
}

// decodeWholeValue decodes a value that is entirely hex
// or entirely base64 (standard or URL alphabet, padding
// optional) into printable text.
func decodeWholeValue(v string) (string, bool) {
	if len(v) < 8 || len(v) > 512 {
		return "", false
	}
	var raw []byte
	var err error
	if isHexText(v) {
		raw, err = hex.DecodeString(v)
	} else {
		padded := v
		if rem := len(padded) % 4; rem != 0 {
			padded += strings.Repeat("=", 4-rem)
		}
		raw, err = base64.StdEncoding.DecodeString(padded)
		if err != nil {
			raw, err = base64.URLEncoding.DecodeString(padded)
		}
	}
	if err != nil || len(raw) == 0 || !utf8.Valid(raw) {
		return "", false
	}
	for _, r := range string(raw) {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return string(raw), true
}

func isHexText(v string) bool {
	if len(v)%2 != 0 {
		return false
	}
	for _, r := range v {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' ||
			r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

// gluedSuffixMatch matches a sensitive token glued to a
// qualifier in one lowercase part with no separator or
// camel hump (dbpassword, webhooksecret, useremail,
// bearertoken). Only longer names qualify, and the
// ordinary words that merely end in a sensitive name
// (microphone, automobile) are excluded, so lookalikes
// (secretary, passwordless, tokenizer) stay quiet: they
// carry the token as a prefix, never a suffix.
func gluedSuffixMatch(parts []string, set map[string]bool) (string, bool) {
	best := ""
	for _, part := range parts {
		for _, variant := range partVariants(part) {
			if gluedLookalikes[variant] {
				continue
			}
			for name := range set {
				if len(name) < 4 || gluedExcluded[name] {
					continue
				}
				prefix := len(variant) - len(name)
				if prefix > 1 && strings.HasSuffix(variant, name) &&
					(name != "role" || prefix >= 4) &&
					len(name) > len(best) {
					best = name
				}
			}
		}
	}
	return best, best != ""
}

var gluedExcluded = map[string]bool{
	"phone": true, "mobile": true,
}

// gluedLookalikes are ordinary words ending in a
// sensitive name without carrying it.
var gluedLookalikes = map[string]bool{"voicemail": true}

// segmentCredentialPair reports a name=value segment
// whose name names a credential (token=…, sessionKey=…),
// headerpolicy parity: it must not print in a template.
func segmentCredentialPair(seg string) bool {
	i := strings.IndexAny(seg, "=:")
	if i <= 0 {
		return false
	}
	name := seg[:i]
	if fieldMatches(name, secretFields) || fieldMatches(name, piiFields) {
		return true
	}
	normalised := normaliseField(name)
	if strings.HasSuffix(normalised, "key") && len(normalised) > 3 {
		switch normalised {
		case "monkey", "turkey", "hockey", "donkey", "whiskey":
			return false
		}
		return true
	}
	return false
}
