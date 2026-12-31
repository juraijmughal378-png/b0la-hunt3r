package mlrank

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Exchange is one recorded request/response in the
// project export format. Only structure is read:
// identity label, method, URL path shape, status, body
// length and JSON key names. Values never leave here.
type Exchange struct {
	IdentityLabel string `json:"identity_label"`
	Method        string `json:"method"`
	URL           string `json:"url"`
	Status        int    `json:"status"`
	ResponseBody  string `json:"response_body"`
}

// privateKeyHints mark key NAMES that suggest private
// data. Only the count is a feature, never the value.
var privateKeyHints = []string{
	"email", "phone", "address", "password", "secret",
	"token", "ssn", "salary", "balance", "private",
	"owner", "birth", "passport", "card",
}

var (
	uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	intRe  = regexp.MustCompile(`^[0-9]+$`)
	hashRe = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
)

// ClassifyID classifies one path segment.
func ClassifyID(seg string) IDType {
	// Fullwidth digits/letters fold; case is preserved
	// (base64 global IDs are case-sensitive).
	seg = strings.Map(func(r rune) rune {
		if r >= '！' && r <= '～' {
			return r - '！' + '!'
		}
		return r
	}, seg)
	switch {
	case intRe.MatchString(seg):
		return IDInt
	case uuidRe.MatchString(seg):
		return IDUUID
	case hashRe.MatchString(seg):
		return IDHash
	case isGlobalID(seg):
		return IDGlobalID
	default:
		return IDSlug
	}
}

// isGlobalID recognises Relay global IDs: base64 of
// "TypeName:123" — decoded only to check the shape,
// the decoded value is never stored or emitted.
func isGlobalID(seg string) bool {
	if len(seg) < 8 {
		return false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		raw, err := enc.DecodeString(seg)
		if err != nil {
			continue
		}
		s := string(raw)
		i := strings.Index(s, ":")
		if i > 0 && intRe.MatchString(s[i+1:]) {
			return true
		}
	}
	return false
}

// pathTemplate replaces ID-like segments with {id} so
// owner/other/anon views of one object group together.
func pathTemplate(path string) (string, IDType, []string) {
	segs := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	id := IDNone
	out := make([]string, len(segs))
	for i, s := range segs {
		t := ClassifyID(s)
		// A segment is an ID if numeric/uuid/hash/global,
		// or a slug in final position after a noun.
		if t != IDSlug || (i == len(segs)-1 && i > 0 && len(s) > 2 &&
			strings.ContainsAny(s, "-_0123456789")) {
			out[i] = "{id}"
			if id == IDNone {
				id = t
			}
		} else if secretSegment(s) {
			// Candidate templates are printed: an email or
			// credential-shaped segment must not ride along.
			out[i] = "{redacted}"
		} else {
			out[i] = strings.ToLower(s)
		}
	}
	return "/" + strings.Join(out, "/"), id, segs
}

// foldSecretSpelling normalises disguised spellings
// of a token segment (lane N2 2026-12-31): repeated
// percent-decoding, full-width ASCII and Cyrillic/
// Greek homoglyphs all fold to the plain spelling
// secretSegment matches, so a token cannot ride into
// a printed template in a decodable/visual disguise.
// Comparison only; displayed text is never rewritten
// by this fold (the segment redacts whole).
func foldSecretSpelling(s string) string {
	for i := 0; i < 3; i++ {
		decoded, err := url.PathUnescape(s)
		if err != nil || decoded == s {
			break
		}
		s = decoded
	}
	return strings.Map(func(r rune) rune {
		if r >= '！' && r <= '～' {
			return r - '！' + '!'
		}
		switch r {
		case 'а', 'А', 'α', 'Α':
			return 'a'
		case 'е', 'Е', 'ε', 'Ε':
			return 'e'
		case 'о', 'О', 'ο', 'Ο':
			return 'o'
		case 'р', 'Р', 'ρ', 'Ρ':
			return 'p'
		case 'с', 'С':
			return 'c'
		case 'у', 'У':
			return 'y'
		case 'х', 'Х', 'χ', 'Χ':
			return 'x'
		case 'і', 'І', 'ι', 'Ι':
			return 'i'
		case 'ј', 'Ј':
			return 'j'
		case 'ѕ', 'Ѕ':
			return 's'
		case 'һ', 'Н', 'Η':
			return 'h'
		case 'к', 'К', 'κ', 'Κ':
			return 'k'
		case 'м', 'М', 'Μ':
			return 'm'
		case 'н':
			return 'h'
		case 'т', 'Т', 'τ', 'Τ':
			return 't'
		case 'в', 'В', 'Β':
			return 'b'
		case 'υ', 'Υ':
			return 'u'
		case 'ν', 'Ν':
			return 'n'
		case 'ω', 'Ω':
			return 'w'
		case 'Ζ':
			return 'z'
		}
		return r
	}, s)
}

func secretSegment(s string) bool {
	s = foldSecretSpelling(s)
	lower := strings.ToLower(s)
	if strings.Contains(s, "@") {
		return true
	}
	for _, prefix := range []string{"whsec_", "sk_live_", "rk_live_",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
		"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xapp-",
		"npm_", "hf_", "glpat-", "token-", "token_", "secret-",
		"secret_", "password-", "password_"} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	// Start-anchored shapes (2026-12-30q): AWS access
	// key IDs, sk- API keys and JWTs leaked verbatim
	// from non-final path segments. Anchored so words
	// merely containing them ("task-force") stay.
	upper := strings.ToUpper(s)
	if strings.HasPrefix(lower, "sk-") ||
		(len(s) >= 20 && strings.HasPrefix(s, "AIza")) ||
		strings.HasPrefix(lower, "ya29.") ||
		(strings.HasPrefix(s, "eyJ") && strings.Contains(s, ".")) ||
		(len(s) >= 20 && (strings.HasPrefix(upper, "AKIA") ||
			strings.HasPrefix(upper, "ASIA"))) {
		return true
	}
	return false
}

// keySet streams the JSON token by token instead of
// truncating then unmarshalling (2026-12-30az): the old
// 1MiB truncation made every valid body over 1MiB fail
// to parse, reporting zero keys. Streaming keeps memory
// at the key set plus the nesting stack; keys are only
// collected to depth 32 and collection stops past 4096
// keys (adversarial nesting/key flood guard — the old
// walk only checked on entry, so one flat object could
// return unbounded keys). Any syntax error, trailing
// value or empty body yields no keys, never partial ones
// (unless the key cap already stopped collection).
func keySet(body string) map[string]bool {
	keys := map[string]bool{}
	decoder := json.NewDecoder(strings.NewReader(body))
	type frame struct {
		object    bool
		expectKey bool
	}
	var stack []frame
	rootDone := false
	// complete marks one finished value in its parent:
	// an object then expects its next key.
	complete := func() {
		if len(stack) == 0 {
			rootDone = true
		} else if top := &stack[len(stack)-1]; top.object {
			top.expectKey = true
		}
	}
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			if rootDone {
				return keys
			}
			return map[string]bool{}
		}
		if err != nil || rootDone {
			return map[string]bool{} // invalid or trailing value
		}
		switch t := token.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, frame{object: true, expectKey: true})
			case '[':
				stack = append(stack, frame{})
			case '}', ']':
				if len(stack) == 0 {
					return map[string]bool{}
				}
				stack = stack[:len(stack)-1]
				complete()
			}
		case string:
			if len(stack) > 0 {
				if top := &stack[len(stack)-1]; top.object && top.expectKey {
					if len(stack)-1 <= 32 {
						keys[proofcontract.FoldIdentityLabel(t)] = true
						if len(keys) > 4096 {
							return keys
						}
					}
					top.expectKey = false
					continue
				}
			}
			complete()
		default: // number, bool, nil
			complete()
		}
	}
}

func privateCount(keys map[string]bool) int {
	n := 0
	for k := range keys {
		for _, h := range privateKeyHints {
			if strings.Contains(k, h) {
				n++
				break
			}
		}
	}
	return n
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if b[k] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// Extract builds unlabelled feature rows (Label is
// LabelUnlabelled until the caller assigns oracle/truth
// — never a placeholder negative) from
// recorded exchanges: one row per method+template that
// has an owner view. owner/other/anon are identity
// labels in the export ("anon"/"" counts as anonymous).
func Extract(exchanges []Exchange, owner, other string) ([]Row, error) {
	// Identity collisions would silently merge roles:
	// owner==other drops the other view, owner/other
	// named "anon" merges with the anonymous view.
	foldOwner := proofcontract.FoldIdentityLabel(owner)
	foldOther := proofcontract.FoldIdentityLabel(other)
	isAnon := func(folded string) bool {
		return folded == "" || folded == "anon" || folded == "anonymous"
	}
	if isAnon(foldOwner) || isAnon(foldOther) || foldOwner == foldOther {
		return nil, fmt.Errorf("mlrank: owner/other identity labels collide")
	}
	type group struct {
		method, template string
		id               IDType
		segs             []string
		views            map[string]Exchange
		// seen tracks every role+path recorded, not
		// just the kept first view per role, so a
		// conflicting repeat of a later object is
		// refused too (2026-12-30q).
		seen map[string]Exchange
	}
	groups := map[string]*group{}
	var order []string
	for _, ex := range exchanges {
		u, err := url.Parse(ex.URL)
		if err != nil {
			return nil, fmt.Errorf("mlrank: bad exchange URL") // never echo URL: may carry credentials
		}
		tmpl, id, segs := pathTemplate(u.Path)
		key := foldMethod(ex.Method) + " " + tmpl
		g, ok := groups[key]
		if !ok {
			g = &group{method: foldMethod(ex.Method),
				template: tmpl, id: id, segs: segs,
				views: map[string]Exchange{},
				seen:  map[string]Exchange{}}
			groups[key] = g
			order = append(order, key)
		}
		role := ""
		switch proofcontract.FoldIdentityLabel(ex.IdentityLabel) {
		case foldOwner:
			role = "owner"
		case foldOther:
			role = "other"
		case "", "anon", "anonymous":
			role = "anon"
		default:
			continue // third identities not in schema v1
		}
		// Conflicting duplicate views (2026-12-29d,
		// scope widened 2026-12-30q): keeping the
		// first silently ranked on whichever copy
		// arrived first. Identical re-emissions stay
		// harmless. A different object id under the
		// same template is a different object, not a
		// conflicting re-emission: the first object
		// stays the template's view — but repeats of
		// that later object are still checked against
		// each other, and the same path respelled
		// (trailing slash, query, fragment) is the
		// same object, not a new one.
		path := strings.TrimRight(u.Path, "/")
		if path == "" {
			path = "/"
		}
		seenKey := role + "\x00" + path
		if prev, dup := g.seen[seenKey]; dup {
			if prev.Status != ex.Status ||
				prev.ResponseBody != ex.ResponseBody {
				return nil, fmt.Errorf(
					"mlrank: conflicting duplicate %s view for one template", role)
			}
		} else {
			g.seen[seenKey] = ex
		}
		if _, ok := g.views[role]; !ok {
			g.views[role] = ex
		}
	}
	sort.Strings(order)

	var rows []Row
	for _, key := range order {
		g := groups[key]
		own, ok := g.views["owner"]
		if !ok {
			continue
		}
		f := make([]float64, len(FeatureNames))
		set := func(name string, v float64) {
			for i, n := range FeatureNames {
				if n == name {
					f[i] = v
					return
				}
			}
		}
		set("method_write", boolF(g.method == "PUT" ||
			g.method == "PATCH" || g.method == "POST"))
		set("method_delete", boolF(g.method == "DELETE"))
		set("id_type", float64(g.id))
		// Saturate at the schema cap (2026-12-30az),
		// like length_ratio: over 10000 segments used
		// to emit a row Validate itself rejected.
		set("path_depth", clamp(float64(len(g.segs)), 0, maxPathDepth))
		lower := strings.ToLower(g.template)
		set("path_user_token", boolF(strings.Contains(lower, "user") ||
			strings.Contains(lower, "account") ||
			strings.Contains(lower, "profile") ||
			strings.Contains(lower, "/me")))
		set("path_admin_token", boolF(strings.Contains(lower, "admin") ||
			strings.Contains(lower, "manage")))
		set("path_collection", boolF(g.id == IDNone))
		set("graphql", boolF(strings.Contains(lower, "graphql")))

		ownKeys := keySet(own.ResponseBody)
		set("status_owner_2xx", boolF(own.Status >= 200 && own.Status < 300))
		set("owner_key_count", float64(len(ownKeys)))
		set("private_keys_owner", float64(privateCount(ownKeys)))

		fill := func(role, suffix string) {
			ex, ok := g.views[role]
			if !ok {
				return
			}
			keys := keySet(ex.ResponseBody)
			set("status_"+suffix+"_2xx",
				boolF(ex.Status >= 200 && ex.Status < 300))
			if suffix == "other" {
				set("status_other_401_403",
					boolF(ex.Status == 401 || ex.Status == 403))
				set("status_other_404", boolF(ex.Status == 404))
			}
			if len(own.ResponseBody) > 0 {
				set("length_ratio_"+suffix, clamp(
					float64(len(ex.ResponseBody))/
						float64(len(own.ResponseBody)), 0, 2))
			} else if len(ex.ResponseBody) > 0 {
				// Empty owner, non-empty other/anon:
				// the ratio is unbounded, so it takes
				// the schema cap — encoding 0 read as
				// "other got nothing" (2026-12-30q).
				// Both empty stays 0.
				set("length_ratio_"+suffix, 2)
			}
			set("key_overlap_"+suffix, jaccard(ownKeys, keys))
			set("private_keys_"+suffix, float64(privateCount(keys)))
		}
		fill("other", "other")
		fill("anon", "anon")
		rows = append(rows, Row{Features: f,
			Label: LabelUnlabelled, Source: "export"})
	}
	return rows, nil
}

// ParseExport reads the project export JSON format.
// Extra fields are tolerated (real exports carry
// request_body), but trailing values, a null document
// and duplicate object keys are rejected: Go's decoder
// silently keeps the last duplicate, so a file a
// reviewer reads as identity_label=alice could extract
// as bob and flip owner/other roles.
func ParseExport(data []byte) ([]Exchange, error) {
	if err := rejectDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("mlrank: parse export: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var ex []Exchange
	if err := decoder.Decode(&ex); err != nil {
		return nil, fmt.Errorf("mlrank: parse export: invalid JSON")
	}
	if ex == nil {
		return nil, fmt.Errorf("mlrank: parse export: not an array")
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return nil, fmt.Errorf("mlrank: parse export: trailing JSON value")
	}
	return ex, nil
}

// rejectDuplicateKeys scans the JSON token stream for
// duplicate (case-folded) keys in any object.
func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	return scanJSONValue(decoder, 0)
}

func scanJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 64 {
		return fmt.Errorf("JSON nested too deeply")
	}
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return fmt.Errorf("invalid JSON")
			}
			key, _ := keyToken.(string)
			folded := strings.ReplaceAll(strings.ToLower(key), "ſ", "s")
			if _, dup := seen[folded]; dup {
				return fmt.Errorf("duplicate JSON object key")
			}
			seen[folded] = struct{}{}
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		if _, err := decoder.Token(); err != nil {
			return fmt.Errorf("invalid JSON")
		}
		return nil
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		if _, err := decoder.Token(); err != nil {
			return fmt.Errorf("invalid JSON")
		}
		return nil
	default:
		return fmt.Errorf("invalid JSON")
	}
}

// displayMethod is the candidate method as printed
// (lane N 2026-12-31 wave3): a token-shaped or
// non-token method (newline, spaces) renders as
// {redacted} instead of riding into ranking output
// beside the redacted template. Grouping still uses
// foldMethod, so extraction is unchanged.
func displayMethod(m string) string {
	folded := foldMethod(m)
	if folded == "" || secretSegment(folded) {
		return "{redacted}"
	}
	for _, r := range folded {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_') {
			return "{redacted}"
		}
	}
	return folded
}

func foldMethod(m string) string {
	return strings.ToUpper(proofcontract.FoldIdentityLabel(m))
}

// Candidate is an extracted row plus its path template
// (shape only, IDs replaced by {id} — safe to print).
type Candidate struct {
	Method   string
	Template string
	Row      Row
}

// ExtractCandidates is Extract with candidate identity
// kept for ranking output.
func ExtractCandidates(exchanges []Exchange, owner, other string) ([]Candidate, error) {
	rows, err := Extract(exchanges, owner, other)
	if err != nil {
		return nil, err
	}
	// Re-derive templates in the same sorted order Extract
	// used: method+template keys with an owner view.
	seen := map[string]bool{}
	var keys []string
	byKey := map[string]Candidate{}
	for _, ex := range exchanges {
		u, err := url.Parse(ex.URL)
		if err != nil {
			return nil, err
		}
		tmpl, _, _ := pathTemplate(u.Path)
		key := foldMethod(ex.Method) + " " + tmpl
		// Fold exactly as Extract does (review
		// 2026-12-28): an owner recorded as "ALICE"
		// groups as the owner view there, so an exact
		// comparison here dropped its template and the
		// counts mismatched.
		if proofcontract.FoldIdentityLabel(ex.IdentityLabel) ==
			proofcontract.FoldIdentityLabel(owner) && !seen[key] {
			seen[key] = true
			keys = append(keys, key)
			byKey[key] = Candidate{
				Method: displayMethod(ex.Method), Template: tmpl}
		}
	}
	sort.Strings(keys)
	if len(keys) != len(rows) {
		return nil, fmt.Errorf("mlrank: candidate/row mismatch")
	}
	out := make([]Candidate, len(rows))
	for i, k := range keys {
		c := byKey[k]
		c.Row = rows[i]
		out[i] = c
	}
	return out, nil
}
