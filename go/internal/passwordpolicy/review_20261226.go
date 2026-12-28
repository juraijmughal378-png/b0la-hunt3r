package passwordpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// foldExtraLetter folds mathematical alphanumeric, circled,
// parenthesised, squared, regional-indicator, small-cap and
// modifier letters to the ASCII letter they imitate
// (2026-12-26 wave-6, sibling parity): a disguised spelling
// must judge and aggregate like the plain one.
func foldExtraLetter(r rune) (rune, bool) {
	for _, base := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= base && r < base+26 {
			return 'A' + r - base, true
		}
		if r >= base+26 && r < base+52 {
			return 'a' + r - base - 26, true
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6, true
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0, true
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c, true
	case r >= 0x1f130 && r <= 0x1f149:
		return 'A' + r - 0x1f130, true
	case r >= 0x1f150 && r <= 0x1f169:
		return 'A' + r - 0x1f150, true
	case r >= 0x1f170 && r <= 0x1f189:
		return 'A' + r - 0x1f170, true
	case r >= 0x1f1e6 && r <= 0x1f1ff:
		return 'A' + r - 0x1f1e6, true
	}
	if folded, ok := smallCapModifier[r]; ok {
		return folded, true
	}
	return r, false
}

var smallCapModifier = map[rune]rune{
	'ᴀ': 'a', 'ᴃ': 'B', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f',
	'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l',
	'ᴍ': 'm', 'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ꞯ': 'q', 'ʀ': 'r',
	'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y',
	'ᴢ': 'z', 'ʰ': 'h', 'ʲ': 'j', 'ʳ': 'r', 'ʷ': 'w', 'ʸ': 'y',
	'ˡ': 'l', 'ˢ': 's', 'ˣ': 'x', 'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c',
	'ᵈ': 'd', 'ᵉ': 'e', 'ᵍ': 'g', 'ᵏ': 'k', 'ᵐ': 'm', 'ⁿ': 'n',
	'ᵒ': 'o', 'ᵖ': 'p', 'ᵗ': 't', 'ᵘ': 'u', 'ᵛ': 'v', 'µ': 'u',
}

// atonHost canonicalises inet_aton loopback/host spellings
// (127.1, 2130706433, 0x7f000001, 0177.0.0.1) to the dotted
// quad, so one origin does not split across spellings
// (2026-12-26 wave-6). Non-aton names return unchanged.
func atonHost(name string) string {
	parts := strings.Split(name, ".")
	if len(parts) > 4 {
		return name
	}
	vals := make([]uint64, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return name
		}
		var v uint64
		var err error
		switch {
		case strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X"):
			v, err = strconv.ParseUint(part[2:], 16, 32)
		case len(part) > 1 && part[0] == '0':
			v, err = strconv.ParseUint(part, 8, 32)
		default:
			for _, c := range part {
				if c < '0' || c > '9' {
					return name
				}
			}
			v, err = strconv.ParseUint(part, 10, 32)
		}
		if err != nil {
			return name
		}
		vals = append(vals, v)
	}
	// aton packing: last part fills the remaining bytes.
	n := len(vals)
	for i := 0; i < n-1; i++ {
		if vals[i] > 255 {
			return name
		}
	}
	if vals[n-1] >= uint64(1)<<(8*(5-n)) {
		return name
	}
	addr := vals[n-1]
	for i := 0; i < n-1; i++ {
		addr |= vals[i] << (8 * (3 - i))
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)).String()
}

var homoglyphLetters = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x',
	'у': 'y', 'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j', 'һ': 'h',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I',
	'Ј': 'J', 'Ѕ': 'S',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ω': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K',
	'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X',
	'Ζ': 'Z', 'ſ': 's', 'ı': 'i',
}

// foldLookalikes folds fullwidth, homoglyph, math/small-cap
// spellings to the plain form and drops format characters
// (2026-12-26 wave-6, sibling parity).
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xff01 && r <= 0xff5e:
			return r - 0xfee0
		case r == 0x3000:
			return ' '
		case r == 0x00ad || r == 0x061c || r == 0x180e ||
			r >= 0x200b && r <= 0x200f ||
			r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 ||
			r >= 0x2066 && r <= 0x2069 ||
			r == 0xfeff || r >= 0xfe00 && r <= 0xfe0f:
			return -1
		}
		if folded, ok := homoglyphLetters[r]; ok {
			return folded
		}
		if folded, ok := foldExtraLetter(r); ok {
			return folded
		}
		return r
	}, s)
}

// containsSecretShape reports a credential shape anywhere in
// s (provider prefix glued in, or a token-shaped field).
func containsSecretShape(s string) bool {
	lower := strings.ToLower(foldLookalikes(s))
	for _, prefix := range []string{
		"sk-live-", "sk_live_", "sk-proj-", "ghp_", "gho_",
		"github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-",
		"xoxr-", "xoxs-", "xoxe-", "dop_v1_", "npm_",
		"pypi-", "shpat_", "akia", "asia", "aiza",
		"whsec_", "rk_live_", "hf_", "ghu_", "ghs_", "ghr_",
		"-----begin",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '|' ||
			r == ',' || r == ';' || r == '{' || r == '}' ||
			r == '\\' || r == '='
	}) {
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

// displayLabel renders one identity label safe to print:
// secret/email/comma-shaped or oversized labels redact with
// a hash suffix so distinct labels stay distinct.
func displayLabel(label string) string {
	label = foldLookalikes(label)
	label = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, label)
	fields := strings.Fields(label)
	if len(fields) == 0 {
		return ""
	}
	label = fields[0]
	if strings.HasPrefix(label, "{redacted}") {
		return label
	}
	if containsSecretShape(label) || strings.Contains(label, "@") ||
		strings.ContainsAny(label, ",;") || len([]rune(label)) > 64 {
		sum := sha256.Sum256([]byte(label))
		return "{redacted}~" + hex.EncodeToString(sum[:4])
	}
	return label
}

func displayLabels(labels []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, label := range labels {
		display := displayLabel(label)
		if display == "" || seen[display] {
			continue
		}
		seen[display] = true
		out = append(out, display)
	}
	return out
}

// displayMethod folds a method to its verb; secret-shaped,
// oversized or non-verb values render {redacted}.
func displayMethod(method string) string {
	folded := foldLookalikes(method)
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, folded)
	cleaned = strings.ToUpper(cleaned)
	if cleaned == "" {
		return ""
	}
	if containsSecretShape(folded) || len(cleaned) > 16 {
		return "{redacted}"
	}
	for _, r := range cleaned {
		if !(('A' <= r && r <= 'Z') || ('0' <= r && r <= '9') || r == '-') {
			return "{redacted}"
		}
	}
	return cleaned
}

// scrubTemplate renders a template segment by segment so a
// hand-built entry cannot leak a credential pair or token.
func scrubTemplate(template string) string {
	parts := strings.Split(template, "/")
	for i, part := range parts {
		parts[i] = scrubSegment(part)
	}
	return strings.Join(parts, "/")
}

func scrubSegment(seg string) string {
	if j := strings.Index(seg, ";"); j >= 0 {
		seg = seg[:j]
	}
	seg = foldLookalikes(seg)
	if seg == "" || seg == "{id}" || seg == "{redacted}" {
		return seg
	}
	if len([]rune(seg)) > 128 {
		return "{redacted}"
	}
	for _, sep := range []string{"=", ":"} {
		if name, _, ok := strings.Cut(seg, sep); ok && isCredentialName(name) {
			return strings.ToLower(name) + "={redacted}"
		}
	}
	return models.FoldPathSegment(seg)
}

func isCredentialName(name string) bool {
	norm := strings.NewReplacer("_", "", "-", "", ".", "", " ", "").
		Replace(strings.ToLower(name))
	switch norm {
	case "password", "passwd", "pwd", "secret", "token",
		"apikey", "auth", "session", "sessionid", "sid",
		"jsessionid", "phpsessid", "aspnetsessionid",
		"connectsid", "authtoken", "accesstoken",
		"refreshtoken", "bearer", "jwt", "otp",
		"passcode", "clientsecret", "cookie",
		"credential", "credentials", "privatekey",
		"authorization", "user", "username", "root":
		return true
	}
	return false
}

func clampCount(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

func cleanStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, s := range statuses {
		if s < 100 || s > 999 || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

// canonicalHost folds host spellings of one origin: case,
// trailing dot, the scheme's own default port, aton and
// IPv6 literal spellings.
func canonicalHost(scheme, host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	name, port := host, ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		name, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		name = host[1 : len(host)-1]
	}
	name = strings.TrimSuffix(name, ".")
	name = atonHost(name)
	if ip := net.ParseIP(name); ip != nil {
		name = ip.String()
	}
	if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	defaultPort := map[string]string{"http": "80", "https": "443"}[strings.ToLower(scheme)]
	if port == "" || port == defaultPort {
		return name
	}
	return name + ":" + port
}

// cleanShapes keeps only canonical shape strings.
func cleanShapes(shapes []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, shape := range shapes {
		if !validShape(shape) {
			shape = "{redacted}"
		}
		if !seen[shape] {
			seen[shape] = true
			out = append(out, shape)
		}
	}
	return out
}

func validShape(shape string) bool {
	kind, rest, ok := strings.Cut(shape, ":")
	if i := strings.Index(rest, "+maxlength="); i >= 0 {
		digits := rest[i+len("+maxlength="):]
		if digits == "" {
			return false
		}
		for _, r := range digits {
			if r < '0' || r > '9' {
				return false
			}
		}
		rest = rest[:i]
	}
	if !ok || kind == "" {
		return false
	}
	for _, r := range kind {
		if !(r >= 'a' && r <= 'z' || r == '-') {
			return false
		}
	}
	switch {
	case rest == "pattern" || rest == "no-minlength":
		return true
	case strings.HasPrefix(rest, "minlength="):
		digits := strings.TrimSuffix(strings.TrimPrefix(rest, "minlength="), "+pattern")
		if digits == "" {
			return false
		}
		for _, r := range digits {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return false
}
