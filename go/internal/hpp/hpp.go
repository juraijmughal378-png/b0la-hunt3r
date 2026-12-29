// Package hpp is the HTTP parameter pollution (HPP)
// inventory over recorded traffic.
//
// When the same parameter arrives more than once —
// `?id=1&id=2` in the query, twice in a form body, as a
// duplicate key in a JSON object, or once in the query
// and once in the body with different values — every
// layer of the stack makes its own choice: a WAF may
// inspect the first copy, the framework may hand the
// handler the last, a backend service may join them, and
// a JSON parser silently keeps only the final key. That
// disagreement is a classic auth/validation bypass
// shape: the value that was checked is not necessarily
// the value that was used, which matters most when the
// parameter carries identity, authorisation or money
// (id, user_id, account_id, tenant, role, admin, amount,
// price, redirect, url, token, owner).
//
// This module inventories what the recordings actually
// show, per (method, template, verdict, parameter,
// source). Only duplicates carrying DIFFERENT values
// count: `id=1&id=1` is common in legitimate clients
// (merged defaults, retried form fields) and every layer
// reads the same value either way, so same-value
// duplicates are not flagged at all.
//   - hpp_security_param_duplicated: a security-relevant
//     parameter duplicated with different values inside
//     one source, served 2xx. Loud.
//   - hpp_cross_source_collision: a security-relevant
//     parameter present in both query and body with
//     different values, served 2xx. Loud. (A
//     non-security cross-source collision folds into
//     hpp_param_duplicated with source "query+body".)
//   - hpp_param_duplicated_many: any parameter present
//     3+ times with different values in one source,
//     served 2xx. Loud: two copies can be an accident of
//     client merging; three different values is a shape
//     somebody constructed.
//   - hpp_param_duplicated: any other parameter present
//     twice with different values, or a non-security
//     query/body collision, served 2xx. Quiet inventory.
//   - hpp_refused_only: a different-valued duplicate
//     shape that was only ever refused (4xx) and never
//     served for that (method, template, parameter,
//     source). Quiet: the refusal is evidence validation
//     is working, recorded so the shape is known to have
//     been tried. Redirects (3xx) and server errors
//     (5xx) are neither served nor a validation refusal
//     and are ignored.
//
// Sources are "query", "body" (form-urlencoded or
// multipart request body; repeated file parts are
// ordinary multi-upload and are not counted), "json"
// (duplicate keys at the top level of a
// JSON object body — nested objects are not counted, and
// a top-level array is not scanned) and "query+body".
// The body kind comes from the recorded content-type
// when header capture recorded one; otherwise it is
// inferred from the body shape (a leading "{" is JSON, a
// strict name=value&… shape is a form). A UTF-8 BOM and
// edge whitespace on a recorded body are transport
// dressing and are stripped before parsing. Parameter
// names are recorded (they are schema) after cleaning
// padding/control/format characters and folding
// lookalike spellings, and a secret-shaped or over-long
// name is folded to "{redacted}" — a secret used as a
// name is a value in disguise; parameter values are only
// compared in memory to tell "different" from "same" and
// are never recorded, hashed into the entry, or echoed
// in Detail. Copies are grouped case- and
// separator-insensitively (ID/id and user_id/userId are
// one parameter to normalising layers; the recorded
// Param is the lexicographically smallest spelling
// seen, so it does not depend on input order), a
// trailing "[]" groups with the bare name while an
// all-bracketed shape is never loud on security grounds
// alone (three or more different values still count as
// duplicated-many), nested spellings are judged by
// their leaf (user[role], account.role, id[0]), entries
// are origin-scoped so one host's shape never merges
// with or suppresses another's,
// and method/identity labels are folded and scrubbed
// before grouping so they cannot split an entry, leak a
// credential, or inject lines into Detail. Across query/JSON, a JSON scalar compares
// by its value spelling (?id=1 with {"id":1} is the same
// copy); within JSON, type-differing copies ("1" vs 1)
// still count as different.
//
// A verdict is a signal, never a finding. The framework
// may take the first (or last) copy consistently at
// every layer, in which case there is no disagreement to
// exploit — recorded traffic alone cannot show which
// copy each layer read. Only a live probe that varies
// the copies and watches which value takes effect (and
// whether a WAF/validator saw the other one) proves
// layer disagreement. Confirmation needs that probe and
// the Week 4 oracle, against lab/allowlisted targets
// with owned test accounts only.
//
// Guardrails: pure and offline, recorded exchanges only,
// no network I/O, inputs never mutated.
package hpp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictSecurityDuplicated = "hpp_security_param_duplicated"
	VerdictCrossSource        = "hpp_cross_source_collision"
	VerdictDuplicatedMany     = "hpp_param_duplicated_many"
	VerdictDuplicated         = "hpp_param_duplicated"
	VerdictRefusedOnly        = "hpp_refused_only"
)

// Sources a duplicate shape was seen in.
const (
	SourceQuery     = "query"
	SourceBody      = "body"
	SourceJSON      = "json"
	SourceQueryBody = "query+body"
)

// manyCopies is the copy count at which a duplicated
// non-security parameter turns loud.
const manyCopies = 3

// securityParams are the parameter names whose value
// carries identity, authorisation, money or navigation
// weight — the names where layers disagreeing about
// which copy wins is a bypass, not a curiosity. Matching
// is on the normalised name (lower-cased, "_" and "-"
// removed), so user_id, userId and USER-ID all match;
// the recorded Param keeps the name as it appeared.
var securityParams = map[string]bool{
	"id": true, "userid": true, "accountid": true,
	"tenant": true, "role": true, "admin": true,
	"amount": true, "price": true, "redirect": true,
	"url": true, "token": true, "owner": true,
	// 2026-12-19: identity/money/navigation names the
	// sibling inventories already treat as
	// security-relevant; duplicated with different
	// values they are a bypass shape, not inventory.
	"tenantid": true, "ownerid": true, "isadmin": true,
	"accesstoken": true, "authtoken": true,
	"sessionid": true, "session": true, "password": true,
	"returnurl": true, "callbackurl": true, "next": true,
	"orgid": true, "organizationid": true,
	"workspaceid": true, "customerid": true,
	"account": true, "user": true, "balance": true,
	"total": true, "discount": true, "permission": true,
	"permissions": true, "scope": true, "email": true,
	"username": true, "verified": true, "isverified": true,
	"csrftoken": true, "csrf": true, "otp": true,
	"secret": true, "apikey": true, "wallet": true,
	"credit": true, "superuser": true, "staff": true,
	"privilege": true, "entitlement": true,
	"clearance": true, "plan": true, "subscription": true,
	"callback": true, "returnto": true, "destination": true,
	"active": true, "approved": true,
	// 2026-12-26 review: credential names that stayed
	// quiet inventory when duplicated.
	"clientsecret": true, "privatekey": true,
	"passwd": true, "pwd": true, "authorization": true,
	"cookie": true, "jwt": true, "creditcard": true,
	"ssn": true, "auth": true,
	// redirect_uri is the OAuth navigation parameter
	// (2026-12-28 review).
	"uri": true, "redirecturi": true,
	// Host/navigation/privilege-flag kin that stayed
	// quiet (2026-12-28 second pass).
	"host": true, "hostname": true, "redirectto": true,
	"isstaff": true, "issuperuser": true,
	// Authorisation/money compound names that stayed
	// quiet inventory when duplicated (2026-12-29 lane K).
	"userrole": true, "accesslevel": true,
	"accounttype": true, "usertype": true,
	"tier": true, "credits": true, "quantity": true,
}

func isSecurityParam(name string) bool {
	// Nested spellings carry their weight in the leaf:
	// account.role is the role parameter to every
	// framework that expands dots, and id[0] is the id
	// parameter at one index. Judging only the whole
	// spelling read both as quiet inventory (Lane AA,
	// 2026-12-23). A bracketed word leaf is narrower:
	// nested identity (user[id]) is ordinary nested-form
	// shape and stays quiet (wave 50 pin), but a
	// privilege/money leaf (user[role], account[balance])
	// duplicated with different values is the bypass
	// shape, not a form convention.
	if i := strings.Index(name, "["); i > 0 && strings.HasSuffix(name, "]") {
		inner := name[strings.LastIndex(name, "[")+1 : len(name)-1]
		if inner == "" || numericRe.MatchString(inner) {
			return isSecurityParam(name[:i])
		}
		return privilegeLeaf(inner)
	}
	if leaf, ok := nestedLeaf(name); ok {
		return isSecurityParam(leaf)
	}
	norm := perfReplacer1.Replace(strings.ToLower(name))
	if securityParams[norm] {
		return true
	}
	// Boundary suffixes: any *_id / *Id / *_token /
	// *_url name carries identity, credential or
	// navigation weight. The boundary requirement keeps
	// lookalikes (valid, grid, tokenize, curl) quiet.
	for _, suffix := range []string{"id", "token", "url", "uri", "secret", "key", "password"} {
		if hasBoundarySuffix(name, suffix) {
			return true
		}
	}
	return false
}

// nestedLeaf extracts the last dotted component of a
// nested parameter spelling (account.role -> role).
// ok is false for a plain name.
func nestedLeaf(name string) (string, bool) {
	if i := strings.LastIndex(name, "."); i > 0 && i < len(name)-1 {
		return name[i+1:], true
	}
	return "", false
}

// privilegeLeaf reports whether a bracketed leaf name
// carries authorisation or money weight, the leaves
// where a duplicated nested key is a bypass shape
// rather than ordinary nested-form data.
func privilegeLeaf(leaf string) bool {
	norm := perfReplacer1.Replace(strings.ToLower(leaf))
	switch norm {
	case "role", "admin", "isadmin", "superuser", "staff",
		"permission", "permissions", "privilege",
		"entitlement", "clearance", "scope", "verified",
		"isverified", "approved", "active", "plan",
		"subscription", "balance", "amount", "price",
		"total", "discount", "credit", "wallet",
		"owner", "ownerid", "token", "email", "password",
		"secret", "apikey", "tenantid", "orgid":
		return true
	}
	return false
}

// hasBoundarySuffix reports whether name ends with suffix
// (case-insensitive) at a separator or camelCase
// boundary, with something before it.
func hasBoundarySuffix(name, suffix string) bool {
	if len(name) <= len(suffix) {
		return false
	}
	tail := name[len(name)-len(suffix):]
	if !strings.EqualFold(tail, suffix) {
		return false
	}
	before := name[len(name)-len(suffix)-1]
	if before == '_' || before == '-' || before == '.' {
		return len(name) > len(suffix)+1
	}
	// camelCase: lowercase/digit before a capitalised
	// suffix (tenantId, callbackUrl, documentID).
	return (before >= 'a' && before <= 'z' || before >= '0' && before <= '9') &&
		tail[0] >= 'A' && tail[0] <= 'Z'
}

// Entry is one parameter-pollution signal for one
// (method, template, verdict, parameter, source).
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Param      string // parameter name only, never a value
	Source     string // SourceQuery | SourceBody | SourceJSON | SourceQueryBody
	MaxCopies  int    // most copies seen in one exchange (query+body: both sides summed)
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail explains the entry in one sentence, value-free.
func (e Entry) Detail() string {
	// Scrub through the same display helpers Analyze
	// uses, so a hand-built entry cannot leak a secret
	// through Param, Identities or Source either.
	param := canonicalParam(e.Param)
	if param == "" {
		param = "{redacted}"
	}
	source := e.Source
	switch source {
	case SourceQuery, SourceBody, SourceJSON, SourceQueryBody:
	default:
		source = "{redacted}"
	}
	identities := make([]string, 0, len(e.Identities))
	for _, id := range e.Identities {
		if cleaned := cleanIdentity(id); cleaned != "" &&
			!contains(identities, cleaned) {
			identities = append(identities, cleaned)
			if len(identities) == 64 {
				break
			}
		}
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	if e.MaxCopies < 0 {
		e.MaxCopies = 0
	}
	statuses := cleanStatuses(e.Statuses)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, strings.Join(identities, ", "), joinStatuses(statuses))
	switch e.Verdict {
	case VerdictSecurityDuplicated:
		return fmt.Sprintf("security parameter %q arrived up to %d times with different values in the %s and was served 2xx; which copy each layer read is unproven — a live probe must vary the copies; %s",
			param, e.MaxCopies, source, seen)
	case VerdictCrossSource:
		return fmt.Sprintf("security parameter %q arrived in both query and body with different values (%d copies in total) and was served 2xx; which source wins per layer is unproven — a live probe must vary the copies; %s",
			param, e.MaxCopies, seen)
	case VerdictDuplicatedMany:
		return fmt.Sprintf("parameter %q arrived up to %d times with different values in the %s and was served 2xx; %s",
			param, e.MaxCopies, source, seen)
	case VerdictDuplicated:
		if e.Source == SourceQueryBody {
			return fmt.Sprintf("parameter %q arrived in both query and body with different values and was served 2xx; %s",
				param, seen)
		}
		return fmt.Sprintf("parameter %q arrived up to %d times with different values in the %s and was served 2xx; %s",
			param, e.MaxCopies, source, seen)
	case VerdictRefusedOnly:
		return fmt.Sprintf("parameter %q arrived with different values in the %s but was only ever refused (4xx), never served; validation appears to reject the duplicate; %s",
			param, source, seen)
	}
	return seen
}

// cleanStatuses dedupes and drops impossible statuses
// so a hand-built Detail cannot inflate its line.
func cleanStatuses(statuses []int) []int {
	seen := map[int]bool{}
	out := []int{}
	for _, s := range statuses {
		if s < 100 || s > 599 || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) == 64 {
			break
		}
	}
	return out
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// observation is one different-valued duplicate shape in
// one exchange, before verdict assignment. Values have
// already been compared and dropped.
type observation struct {
	param string
	// group is the aggregation identity of the
	// parameter. It differs from param when the name
	// redacted: distinct secret/long names all display
	// "{redacted}" but are distinct parameters and must
	// never group (or duplicate) against each other.
	group  string
	source string
	copies int
	cross  bool
	// bracketOnly: every copy arrived as name[] — an
	// ordinary multi-value shape, never loud on
	// security grounds alone.
	bracketOnly bool
}

// verdictFor maps an observation to its served verdict
// and loudness.
func verdictFor(o observation) (string, bool) {
	security := isSecurityParam(strings.TrimSuffix(o.param, "[]")) && !o.bracketOnly
	switch {
	case o.cross && security:
		return VerdictCrossSource, true
	case o.cross:
		return VerdictDuplicated, false
	case security:
		return VerdictSecurityDuplicated, true
	case o.copies >= manyCopies:
		return VerdictDuplicatedMany, true
	default:
		return VerdictDuplicated, false
	}
}

// Analyze inventories parameter-pollution shapes in
// exchanges.
func Analyze(exchanges []models.Exchange) []Entry {
	// Origin-scoped, like the sibling inventories: the
	// same path on two hosts is different surface, so
	// hits/identities must not merge across origins and
	// one host's served shape must not suppress another
	// host's refused-only shape (Lane AA, 2026-12-23).
	type key struct {
		origin, method, template, verdict, param, source string
	}
	// shapeKey identifies a duplicate shape regardless of
	// verdict, so a served shape suppresses its
	// refused-only twin.
	type shapeKey struct {
		origin, method, template, param, source string
	}
	served := map[key]*Entry{}
	refused := map[shapeKey]*Entry{}
	servedShapes := map[shapeKey]bool{}

	record := func(dst *Entry, copies int, e models.Exchange) {
		dst.Hits++
		if copies > dst.MaxCopies {
			dst.MaxCopies = copies
		}
		if id := cleanIdentity(e.IdentityLabel); id != "" && !contains(dst.Identities, id) {
			dst.Identities = append(dst.Identities, id)
		}
		if !containsInt(dst.Statuses, e.Status) {
			dst.Statuses = append(dst.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		isServed := e.Status >= 200 && e.Status <= 299
		isRefused := e.Status >= 400 && e.Status <= 499
		if !isServed && !isRefused {
			continue
		}
		obs := observations(e)
		if len(obs) == 0 {
			continue
		}
		template := templateOf(e.URL)
		origin := canonicalOrigin(e.URL)
		for _, o := range obs {
			method := cleanMethod(e.Method)
			group := o.group
			if group == "" {
				group = groupKey(o.param)
			}
			sk := shapeKey{origin, method, template, group, o.source}
			if isServed {
				verdict, loud := verdictFor(o)
				k := key{origin, method, template, verdict, group, o.source}
				en, ok := served[k]
				if !ok {
					en = &Entry{Template: template, Method: method,
						Verdict: verdict, Loud: loud, Param: o.param, Source: o.source}
					served[k] = en
				} else if o.param < en.Param {
					en.Param = o.param
				}
				record(en, o.copies, e)
				servedShapes[sk] = true
			} else {
				en, ok := refused[sk]
				if !ok {
					en = &Entry{Template: template, Method: method,
						Verdict: VerdictRefusedOnly, Param: o.param, Source: o.source}
					refused[sk] = en
				} else if o.param < en.Param {
					en.Param = o.param
				}
				record(en, o.copies, e)
			}
		}
	}

	// Rows carry their origin and parameter group so the
	// sort is total: entries from different origins (or
	// distinct redacted parameters) can share every
	// rendered field, and map iteration order must never
	// leak into the output.
	type row struct {
		entry  Entry
		origin string
		group  string
	}
	rows := make([]row, 0, len(served)+len(refused))
	for k, en := range served {
		rows = append(rows, row{finish(en), k.origin, k.param})
	}
	for sk, en := range refused {
		if servedShapes[sk] {
			continue // served at least once: not refused-only
		}
		rows = append(rows, row{finish(en), sk.origin, sk.param})
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i].entry, rows[j].entry
		if a.Loud != b.Loud {
			return a.Loud // loud first
		}
		if a.Template != b.Template {
			return a.Template < b.Template
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict
		}
		if a.Param != b.Param {
			return a.Param < b.Param
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if rows[i].origin != rows[j].origin {
			return rows[i].origin < rows[j].origin
		}
		return rows[i].group < rows[j].group
	})
	out := make([]Entry, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.entry)
	}
	return out
}

// canonicalOrigin is the grouping origin of a recorded
// URL: scheme and host folded, trailing dots trimmed,
// ports compared numerically with defaults dropped, and
// loopback spellings unified. It is a grouping key only,
// never rendered (methodoverride precedent).
func canonicalOrigin(rawURL string) string {
	rawURL = foldSchemePrefix(strings.TrimSpace(rawURL))
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		// Malformed recordings group by their raw
		// authority spelling, hashed so no credential
		// in it is carried anywhere.
		if i := strings.Index(rawURL, "://"); i >= 0 {
			rest := rawURL[i+3:]
			if j := strings.IndexAny(rest, "/?#"); j >= 0 {
				rest = rest[:j]
			}
			return "raw~" + shortHash(strings.ToLower(rest))
		}
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(foldLookalikes(parsed.Hostname()))
	// UTS46 label separators: the ideographic full stops
	// name the same host as the ASCII dot
	// (2026-12-29 lane AF second pass).
	host = strings.NewReplacer("\u3002", ".", "\uff61", ".").Replace(host)
	host = strings.TrimRight(host, ".")
	if strings.Contains(host, "xn--") {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if strings.HasPrefix(label, "xn--") {
				if decoded, ok := decodePunycodeLabel(label[4:]); ok {
					labels[i] = foldLookalikes(decoded)
				}
			}
		}
		host = strings.Join(labels, ".")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	} else if ip, ok := parseAtonIPv4(host); ok {
		if ip.IsLoopback() {
			host = "localhost"
		} else {
			host = ip.String()
		}
	}
	port := parsed.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
			if scheme == "https" && n == 443 || scheme == "http" && n == 80 ||
				scheme == "wss" && n == 443 || scheme == "ws" && n == 80 ||
				scheme == "ftp" && n == 21 {
				port = ""
			}
		}
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host
}

func finish(en *Entry) Entry {
	sort.Strings(en.Identities)
	sort.Ints(en.Statuses)
	return *en
}

// paramValues groups one source's parameters by
// lower-cased cleaned name -> values in arrival order,
// remembering the smallest spelling seen for display.
// Values live only for the duration of one exchange's
// analysis.
type paramValues struct {
	order   []string // lower-cased group keys, first-seen order
	display map[string]string
	values  map[string][]string
	// comparable marks names whose every value can be
	// compared across sources (JSON objects/arrays
	// cannot; everything else can).
	comparable map[string]bool
	// bracketOnly marks groups whose every copy arrived
	// with a trailing "[]" marker.
	bracketOnly map[string]bool
}

func newParamValues() *paramValues {
	return &paramValues{display: map[string]string{},
		values: map[string][]string{}, comparable: map[string]bool{},
		bracketOnly: map[string]bool{}}
}

func (p *paramValues) add(name, value string, comparable bool) {
	raw := strings.TrimSpace(foldLookalikes(name))
	name = canonicalParam(name)
	if name == "" {
		return
	}
	group := groupKey(name)
	if name == "{redacted}" {
		// Redaction is display-only: group by a hash of
		// the real (normalised) name so two different
		// secret/long parameter names are not conflated
		// into one duplicate shape, while the same name
		// still groups across query and body (Lane AA).
		group = "{redacted}~" + shortHash(groupKey(raw))
	}
	if _, ok := p.values[group]; !ok {
		p.order = append(p.order, group)
		p.display[group] = name
		p.comparable[group] = true
		p.bracketOnly[group] = true
	} else if name < p.display[group] {
		p.display[group] = name
	}
	if !strings.HasSuffix(name, "[]") {
		p.bracketOnly[group] = false
	}
	p.values[group] = append(p.values[group], value)
	if !comparable {
		p.comparable[group] = false
	}
}

// duplicates returns the different-valued duplicate
// observations of one source.
func (p *paramValues) duplicates(source string) []observation {
	var out []observation
	for _, group := range p.order {
		vals := p.values[group]
		if len(vals) >= 2 && !allEqual(vals) {
			out = append(out, observation{param: p.display[group], group: group,
				source: source, copies: len(vals),
				bracketOnly: p.bracketOnly[group]})
		}
	}
	return out
}

// groupKey is the grouping form of a parameter name:
// lower-cased with separators removed, so user_id,
// userId and USER-ID are one parameter to the layers
// that normalise separators — splitting them would hide
// the pollution shape.
func groupKey(name string) string {
	name = strings.TrimSuffix(name, "[]")
	return perfReplacer2.
		Replace(strings.ToLower(name))
}

// canonicalParam cleans a parameter name as sent —
// padding, control, format and lookalike characters
// folded, case and separators preserved — and folds a
// secret-shaped or over-long name to "{redacted}" so a
// secret used as a name never rides into a report. A
// A trailing "[]" array marker groups with the bare
// name (id[] and id are the same parameter to
// array-collapsing layers), but an all-bracketed shape
// stays quiet inventory: ordinary multi-value clients
// send id[] twice on purpose. Indexed id[0]/id[1] stay
// distinct spellings.
func canonicalParam(name string) string {
	name = strings.TrimSpace(foldLookalikes(name))
	if name == "" {
		return ""
	}
	if len(name) > 48 || models.IsTokenPathSegment(name) ||
		containsSecretShape(name) || credentialPairName(name) {
		return "{redacted}"
	}
	return name
}

// credentialPairName reports whether a name is a glued
// credential assignment (password=<value>,
// token:<value>) — the value half is a secret in
// disguise.
func credentialPairName(name string) bool {
	for _, sep := range []string{"=", ":"} {
		if head, _, found := strings.Cut(name, sep); found {
			switch strings.TrimSpace(strings.ToLower(head)) {
			case "password", "passwd", "pwd", "token", "secret",
				"api_key", "apikey", "auth", "session", "cookie",
				"authorization", "credential", "access_token":
				return true
			}
		}
	}
	return false
}

// secretPrefixes are credential shapes that count as a
// secret wherever they appear, even glued inside a
// longer label or name.
var secretPrefixes = []string{
	"sk-live-", "sk-proj-", "ghp_", "gho_", "ghu_", "ghs_",
	"ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin", "akia", "asia",
	"aiza", "gocspx-", "npm_", "pypi-", "shpat_", "dop_v1_",
}

// containsSecretShape reports whether s carries a
// credential shape: a known prefix anywhere, an
// email-shaped field, or a token-shaped field.
func containsSecretShape(s string) bool {
	lower := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '/' || r == ':' || r == '\\' ||
			r == '|' || r == ',' || r == ';' || r == '='
	}) {
		if models.IsTokenPathSegment(field) || isEmailShaped(field) {
			return true
		}
	}
	return false
}

func isEmailShaped(s string) bool {
	at := strings.LastIndex(s, "@")
	// A dotless domain (alice@localhost) is still an
	// email-shaped value, not schema.
	return at > 0 && at < len(s)-1 &&
		!strings.ContainsAny(s, " \t")
}

// foldLookalikes folds fullwidth and homoglyph letters
// to the Latin letter they imitate and drops control,
// format and bidi characters, so a lookalike spelling
// aggregates with the plain one instead of splitting an
// entry or spoofing a report.
func foldLookalikes(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || isFormatRune(r) ||
			unicode.Is(unicode.Mn, r) {
			return -1
		}
		if r == 0x00a0 {
			return ' '
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		if folded, ok := homoglyphs[r]; ok {
			return folded
		}
		if folded, ok := foldMathCircled(r); ok {
			return folded
		}
		return r
	}, s)
}

func isFormatRune(r rune) bool {
	switch {
	case r >= 0x200b && r <= 0x200f, r >= 0x202a && r <= 0x202e,
		r >= 0x2060 && r <= 0x2064, r >= 0x2066 && r <= 0x2069:
		return true
	}
	switch r {
	case 0x00ad, 0x061c, 0x180e, 0xfeff, 0xfffc:
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// homoglyphs folds lookalike letters (Cyrillic and Greek
// letters that render as Latin ones, plus common
// accented Latin) to the Latin letter they imitate.
var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's', 'ј': 'j',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ѕ': 'S',
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'ν': 'v', 'κ': 'k',
	'ι': 'i', 'ω': 'w', 'χ': 'x', 'Α': 'A', 'Β': 'B', 'Ε': 'E',
	'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O',
	'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Ζ': 'Z',
	'à': 'a', 'á': 'a', 'â': 'a', 'ä': 'a', 'è': 'e', 'é': 'e',
	'ê': 'e', 'ë': 'e', 'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'ö': 'o', 'ù': 'u', 'ú': 'u',
	'û': 'u', 'ü': 'u', 'ý': 'y', 'ÿ': 'y', 'ñ': 'n', 'ç': 'c',
}

// cleanIdentity normalises an identity label for
// grouping and display: lookalikes folded, format and
// control characters dropped, case folded, padding
// trimmed. A secret- or email-shaped label renders
// "{redacted}~hash" so distinct labels stay distinct
// records without printing the value; long labels cap
// with a hash suffix. An empty result is not recorded.
func cleanIdentity(label string) string {
	label = strings.TrimSpace(foldLookalikes(label))
	// First field only, as sibling inventories fold: a
	// spaced label is one identity, and a comma in it
	// must not forge a second in the joined list.
	if fields := strings.Fields(label); len(fields) > 0 {
		label = fields[0]
	} else {
		return ""
	}
	label = strings.ToLower(label)
	if containsSecretShape(label) || strings.ContainsAny(label, ",;") {
		return "{redacted}~" + shortHash(label)
	}
	if runes := []rune(label); len(runes) > 128 {
		return string(runes[:128]) + "~" + shortHash(label)
	}
	return label
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// cleanMethod normalises a method token for grouping:
// lookalikes folded, whitespace/control dressing
// removed, upper-cased. A secret-shaped, over-long or
// non-method-shaped recorded method renders
// "{redacted}" instead of printing the value.
func cleanMethod(method string) string {
	method = strings.ToUpper(strings.Map(func(r rune) rune {
		if r <= 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, foldLookalikes(method)))
	if method == "" {
		return method
	}
	if len(method) > 16 || containsSecretShape(method) {
		return "{redacted}"
	}
	for _, r := range method {
		if !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
			return "{redacted}"
		}
	}
	return method
}

func allEqual(vals []string) bool {
	for _, v := range vals[1:] {
		if v != vals[0] {
			return false
		}
	}
	return true
}

// observations extracts every different-valued duplicate
// shape of one exchange: within query, within body
// (form or JSON), and across query/body.
func observations(e models.Exchange) []observation {
	query := parseQuery(e.URL)
	body, bodySource := parseBody(e)

	out := query.duplicates(SourceQuery)
	out = append(out, body.duplicates(bodySource)...)

	// Cross-source: same name on both sides, comparable
	// values, and not every copy identical. Same-value
	// collisions are as benign as same-value duplicates.
	// A JSON scalar compares by its value spelling, so
	// ?id=1 with {"id":1} (or true/null) is one copy
	// twice, not a collision; the type prefix only
	// distinguishes copies within the JSON body itself.
	for _, group := range query.order {
		bodyVals, ok := body.values[group]
		if !ok || !body.comparable[group] {
			continue
		}
		all := append([]string{}, query.values[group]...)
		for _, bv := range bodyVals {
			if bodySource == SourceJSON {
				if _, bare, found := strings.Cut(bv, ":"); found {
					bv = bare
				}
			}
			all = append(all, bv)
		}
		if !allEqual(all) {
			param := query.display[group]
			if body.display[group] < param {
				param = body.display[group]
			}
			out = append(out, observation{
				param: param, group: group, source: SourceQueryBody,
				copies: len(all), cross: true,
				bracketOnly: query.bracketOnly[group] && body.bracketOnly[group],
			})
		}
	}
	return out
}

// parseQuery parses the URL query manually so duplicate
// names survive in arrival order (url.Values would keep
// them too, but manual parsing also drops malformed
// pairs instead of failing the whole query). Pairs with
// a bad percent-escape or an empty name are skipped.
// Only "&" separates pairs.
func parseQuery(rawURL string) *paramValues {
	p := newParamValues()
	rawURL = foldSchemePrefix(rawURL)
	parsed, err := url.Parse(rawURL)
	if err != nil {
		// A malformed path escape must not hide a real
		// duplicated query the framework still reads
		// (methodoverride precedent, Lane AA). A "?"
		// inside the fragment is not a query.
		if i := strings.Index(rawURL, "?"); i >= 0 {
			if hash := strings.Index(rawURL, "#"); hash < 0 || i < hash {
				rawQuery := rawURL[i+1:]
				if j := strings.Index(rawQuery, "#"); j >= 0 {
					rawQuery = rawQuery[:j]
				}
				parsePairs(p, rawQuery)
			}
		}
		return p
	}
	parsePairs(p, parsed.RawQuery)
	return p
}

// parsePairs parses an application/x-www-form-urlencoded
// string (query or form body) into p.
func parsePairs(p *paramValues, s string) {
	for _, pair := range strings.Split(s, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(name)
		if err != nil || name == "" {
			continue
		}
		value, err = url.QueryUnescape(value)
		if err != nil {
			continue
		}
		p.add(name, value, true)
	}
}

// parseBody parses the request body as form pairs, a
// JSON object or multipart fields, per the recorded
// content-type when one was captured, else by body
// shape. It returns the parameters and their source
// label; an unrecognised or malformed body yields no
// parameters.
func parseBody(e models.Exchange) (*paramValues, string) {
	empty := newParamValues()
	body := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(e.RequestBody), "\ufeff"))
	if body == "" {
		return empty, SourceBody
	}
	if cts := contentTypeValues(e.RequestHeaders); len(cts) > 0 {
		// Repeated Content-Type records: every record is
		// consulted, not just the first — a form body
		// declared by the second record is still a form
		// body to the layer that honours it.
		joined := strings.ToLower(foldLookalikes(strings.Join(cts, ",")))
		switch {
		case strings.Contains(joined, "application/x-www-form-urlencoded"):
			p := newParamValues()
			parsePairs(p, body)
			return p, SourceBody
		case strings.Contains(joined, "multipart/form-data"):
			return parseMultipartBody(body), SourceBody
		case strings.Contains(joined, "json"):
			return parseJSONBody(body), SourceJSON
		case strings.Contains(joined, "xml"):
			return parseXMLBody(body), SourceBody
		default:
			return empty, SourceBody
		}
	}
	// No recorded content-type: infer from shape.
	if strings.HasPrefix(strings.TrimSpace(body), "{") {
		return parseJSONBody(body), SourceJSON
	}
	if strings.Contains(strings.ToLower(body), "content-disposition:") {
		return parseMultipartBody(body), SourceBody
	}
	if strings.HasPrefix(body, "<") {
		return parseXMLBody(body), SourceBody
	}
	if formShaped(body) {
		p := newParamValues()
		parsePairs(p, body)
		return p, SourceBody
	}
	return empty, SourceBody
}

// multipartFieldRe matches one multipart form field:
// disposition parameters before/after the name, the
// name (quoted, single-quoted or bare token), then the
// value up to the next boundary line. A part carrying
// filename= is a file upload — repeated file parts
// under one name are ordinary multi-upload, not
// pollution — and is skipped in code (Lane AA:
// duplicate multipart fields were invisible, although
// layers disagree on first-vs-last exactly as with
// form fields).
var multipartFieldRe = regexp.MustCompile(
	"(?is)content-disposition:\\s*form-data;([^\\r\\n]*)\\bname\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s;]+))([^\\r\\n]*)(?:\\r\\n|\\n)(?:[A-Za-z-]+:[^\\r\\n]*(?:\\r\\n|\\n))*(?:\\r\\n|\\n)(.*?)(?:\\r?\\n--|\\z)")

var filenameParamRe = regexp.MustCompile(`(?i)\bfilename\s*=`)

func parseMultipartBody(body string) *paramValues {
	p := newParamValues()
	for _, m := range multipartFieldRe.FindAllStringSubmatch(body, -1) {
		if filenameParamRe.MatchString(m[1]) || filenameParamRe.MatchString(m[5]) {
			continue
		}
		name := m[2]
		if name == "" {
			name = m[3]
		}
		if name == "" {
			name = m[4]
		}
		value := strings.TrimSuffix(strings.TrimSuffix(m[6], "\r\n"), "\n")
		p.add(name, value, true)
	}
	return p
}

// parseXMLBody collects the leaf direct children of an
// XML body's root element: <request><id>1</id><id>2</id>
// </request> is the XML spelling of a duplicated field,
// and parsers disagree on first-vs-last exactly as with
// form fields (2026-12-28 second pass: XML bodies were
// never parsed). Nested elements are not counted — a
// repeated list item is ordinary shape, mirroring the
// JSON top-level rule — and a malformed body yields no
// parameters at all.
func parseXMLBody(body string) *paramValues {
	p := newParamValues()
	dec := xml.NewDecoder(strings.NewReader(body))
	depth := 0
	rootClosed := false
	var leafName string
	var leafText strings.Builder
	leafNested := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF && rootClosed {
				return p
			}
			return newParamValues()
		}
		switch tok := tok.(type) {
		case xml.StartElement:
			if rootClosed {
				return newParamValues() // second root
			}
			depth++
			if depth == 2 {
				leafName, leafNested = tok.Name.Local, false
				leafText.Reset()
			} else if depth > 2 {
				leafNested = true
			}
		case xml.EndElement:
			if depth == 2 && leafName != "" && !leafNested {
				p.add(leafName, strings.TrimSpace(leafText.String()), true)
			}
			if depth == 2 {
				leafName = ""
			}
			depth--
			if depth == 0 {
				rootClosed = true
			}
			if depth < 0 {
				return newParamValues()
			}
		case xml.CharData:
			if depth == 2 && leafName != "" {
				leafText.Write(tok)
			} else if depth == 0 && strings.TrimSpace(string(tok)) != "" {
				return newParamValues() // junk outside root
			}
		}
	}
}

// formShaped reports whether a body is strictly
// name=value pairs joined by "&", the shape a form post
// has and free text almost never does.
func formShaped(body string) bool {
	for _, pair := range strings.Split(body, "&") {
		name, _, found := strings.Cut(pair, "=")
		if !found || name == "" {
			return false
		}
		for _, r := range name {
			ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
				r >= '0' && r <= '9' || strings.ContainsRune("_-.[]%+", r)
			if !ok {
				return false
			}
		}
	}
	return true
}

// parseJSONBody scans the top level of a JSON object
// body for duplicate keys. encoding/json cannot be used:
// it silently keeps the last duplicate, which is exactly
// the behaviour under inventory. A malformed body yields
// no parameters at all — partial scans of broken JSON
// would invent shapes.
func parseJSONBody(body string) *paramValues {
	p := newParamValues()
	body = strings.TrimPrefix(strings.TrimSpace(body), "\ufeff")
	s := &jsonScanner{s: body}
	s.skipWS()
	if !s.consume('{') {
		return p
	}
	s.skipWS()
	if s.consume('}') {
		if s.atEnd() {
			return p
		}
		return newParamValues()
	}
	for {
		s.skipWS()
		key, ok := s.parseString()
		if !ok {
			return newParamValues()
		}
		s.skipWS()
		if !s.consume(':') {
			return newParamValues()
		}
		s.skipWS()
		if s.i < len(s.s) && s.s[s.i] == '[' {
			// A string-array value carries one copy of
			// the parameter per element
			// ({"role":["viewer","admin"]}), exactly
			// like duplicated keys (2026-12-29 lane AX
			// third pass). Any other array stays one
			// composite value, so identical composite
			// copies remain the same value.
			s.i++
			var elements []string
			allStrings := true
			s.skipWS()
			if !s.consume(']') {
				for {
					s.skipWS()
					value, _, ok := s.parseValue(1)
					if !ok {
						return newParamValues()
					}
					if !strings.HasPrefix(value, "s:") {
						allStrings = false
					}
					elements = append(elements, value)
					s.skipWS()
					if s.consume(']') {
						break
					}
					if !s.consume(',') {
						return newParamValues()
					}
				}
			}
			if allStrings && len(elements) > 0 {
				for _, value := range elements {
					p.add(key, value, true)
				}
			} else {
				p.add(key, "c:["+strings.Join(elements, ",")+"]", false)
			}
		} else {
			value, comparable, ok := s.parseValue(0)
			if !ok {
				return newParamValues()
			}
			p.add(key, value, comparable)
		}
		s.skipWS()
		if s.consume('}') {
			break
		}
		if !s.consume(',') {
			return newParamValues()
		}
	}
	if !s.atEnd() {
		return newParamValues()
	}
	return p
}

// maxJSONDepth caps nested-value skipping so a
// pathological body cannot exhaust the stack.
const maxJSONDepth = 100

// jsonScanner is a minimal strict JSON scanner: enough
// to walk one object level and skip nested values
// without interpreting them.
type jsonScanner struct {
	s string
	i int
}

func (s *jsonScanner) skipWS() {
	for s.i < len(s.s) {
		switch s.s[s.i] {
		case ' ', '\t', '\n', '\r':
			s.i++
		default:
			return
		}
	}
}

func (s *jsonScanner) consume(c byte) bool {
	if s.i < len(s.s) && s.s[s.i] == c {
		s.i++
		return true
	}
	return false
}

// atEnd reports whether only whitespace remains.
func (s *jsonScanner) atEnd() bool {
	s.skipWS()
	return s.i == len(s.s)
}

// parseString parses a JSON string at the cursor and
// returns its decoded value, so an escaped key
// ("i\u0064") compares equal to its plain spelling.
func (s *jsonScanner) parseString() (string, bool) {
	if !s.consume('"') {
		return "", false
	}
	var b strings.Builder
	for s.i < len(s.s) {
		c := s.s[s.i]
		switch {
		case c == '"':
			s.i++
			return b.String(), true
		case c == '\\':
			s.i++
			if s.i >= len(s.s) {
				return "", false
			}
			esc := s.s[s.i]
			s.i++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, ok := s.parseUnicodeEscape()
				if !ok {
					return "", false
				}
				b.WriteRune(r)
			default:
				return "", false
			}
		case c < 0x20:
			return "", false // unescaped control character
		default:
			b.WriteByte(c)
			s.i++
		}
	}
	return "", false // unterminated
}

// parseUnicodeEscape parses the XXXX of a \uXXXX escape
// (cursor is just past the "u"), combining surrogate
// pairs. A lone surrogate decodes to U+FFFD, as
// encoding/json does.
func (s *jsonScanner) parseUnicodeEscape() (rune, bool) {
	r, ok := s.hex4()
	if !ok {
		return 0, false
	}
	if r >= 0xD800 && r <= 0xDBFF {
		// High surrogate: combine with a following
		// \uDC00–\uDFFF if one is present.
		save := s.i
		if s.i+1 < len(s.s) && s.s[s.i] == '\\' && s.s[s.i+1] == 'u' {
			s.i += 2
			if lo, ok := s.hex4(); ok && lo >= 0xDC00 && lo <= 0xDFFF {
				return 0x10000 + (r-0xD800)<<10 + (lo - 0xDC00), true
			}
			s.i = save
		}
		return 0xFFFD, true
	}
	if r >= 0xDC00 && r <= 0xDFFF {
		return 0xFFFD, true
	}
	return r, true
}

func (s *jsonScanner) hex4() (rune, bool) {
	if s.i+4 > len(s.s) {
		return 0, false
	}
	var r rune
	for j := 0; j < 4; j++ {
		c := s.s[s.i+j]
		r <<= 4
		switch {
		case c >= '0' && c <= '9':
			r += rune(c - '0')
		case c >= 'a' && c <= 'f':
			r += rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			r += rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	s.i += 4
	return r, true
}

// parseValue parses one JSON value at the cursor and
// returns its comparison form: the decoded string for
// strings, the raw token for numbers/booleans/null, and
// whitespace-normalised raw text for objects/arrays
// (comparable=false for those two — a query value can
// never be meaningfully compared with a JSON object).
// Number tokens compare as written: 1 and 1.0 count as
// different copies, which is the conservative reading
// for a pollution inventory.
func (s *jsonScanner) parseValue(depth int) (string, bool, bool) {
	if depth > maxJSONDepth || s.i >= len(s.s) {
		return "", false, false
	}
	switch c := s.s[s.i]; {
	case c == '"':
		v, ok := s.parseString()
		return "s:" + v, true, ok
	case c == '{' || c == '[':
		start := s.i
		if !s.skipComposite(depth) {
			return "", false, false
		}
		return "c:" + normalizeRaw(s.s[start:s.i]), false, true
	case c == 't':
		return s.parseLiteral("true")
	case c == 'f':
		return s.parseLiteral("false")
	case c == 'n':
		return s.parseLiteral("null")
	default:
		return s.parseNumber()
	}
}

func (s *jsonScanner) parseLiteral(word string) (string, bool, bool) {
	if strings.HasPrefix(s.s[s.i:], word) {
		s.i += len(word)
		return "l:" + word, true, true
	}
	return "", false, false
}

// parseNumber validates and consumes a JSON number.
func (s *jsonScanner) parseNumber() (string, bool, bool) {
	start := s.i
	if s.i < len(s.s) && s.s[s.i] == '-' {
		s.i++
	}
	if s.i >= len(s.s) {
		return "", false, false
	}
	if s.s[s.i] == '0' {
		s.i++
	} else if s.s[s.i] >= '1' && s.s[s.i] <= '9' {
		for s.i < len(s.s) && s.s[s.i] >= '0' && s.s[s.i] <= '9' {
			s.i++
		}
	} else {
		return "", false, false
	}
	if s.i < len(s.s) && s.s[s.i] == '.' {
		s.i++
		if s.i >= len(s.s) || s.s[s.i] < '0' || s.s[s.i] > '9' {
			return "", false, false
		}
		for s.i < len(s.s) && s.s[s.i] >= '0' && s.s[s.i] <= '9' {
			s.i++
		}
	}
	if s.i < len(s.s) && (s.s[s.i] == 'e' || s.s[s.i] == 'E') {
		s.i++
		if s.i < len(s.s) && (s.s[s.i] == '+' || s.s[s.i] == '-') {
			s.i++
		}
		if s.i >= len(s.s) || s.s[s.i] < '0' || s.s[s.i] > '9' {
			return "", false, false
		}
		for s.i < len(s.s) && s.s[s.i] >= '0' && s.s[s.i] <= '9' {
			s.i++
		}
	}
	return "n:" + s.s[start:s.i], true, true
}

// skipComposite skips a nested object or array,
// validating its structure (strings, keys, colons,
// commas) without recording anything inside it —
// duplicate keys below the top level are not this
// module's signal.
func (s *jsonScanner) skipComposite(depth int) bool {
	open := s.s[s.i]
	closeByte := byte('}')
	if open == '[' {
		closeByte = ']'
	}
	s.i++
	s.skipWS()
	if s.consume(closeByte) {
		return true
	}
	for {
		s.skipWS()
		if open == '{' {
			if _, ok := s.parseString(); !ok {
				return false
			}
			s.skipWS()
			if !s.consume(':') {
				return false
			}
			s.skipWS()
		}
		if _, _, ok := s.parseValue(depth + 1); !ok {
			return false
		}
		s.skipWS()
		if s.consume(closeByte) {
			return true
		}
		if !s.consume(',') {
			return false
		}
	}
}

// normalizeRaw strips whitespace outside strings from a
// raw JSON composite and re-spells strings canonically,
// so two copies differing only in formatting or escape
// spelling ("\u0061" vs "a") compare equal. The raw text
// was already validated by skipComposite.
func normalizeRaw(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); {
		c := raw[i]
		switch c {
		case '"':
			sc := &jsonScanner{s: raw[i:]}
			if v, ok := sc.parseString(); ok {
				b.WriteString(strconv.Quote(v))
				i += sc.i
			} else {
				b.WriteByte(c)
				i++
			}
		case ' ', '\t', '\n', '\r':
			i++ // formatting only: drop
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of an endpoint.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(foldSchemePrefix(rawURL))
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		seg = foldLookalikes(seg)
		// Matrix parameters (;jsessionid=...) never
		// belong in a template, and dot segments are
		// path dressing normalising layers resolve:
		// keeping either split one route into two
		// templates (Lane AA; sibling precedent).
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
			continue
		}
		// Colon custom-method shape (/orders/42:cancel):
		// the ID half folds, the action half is route
		// structure — printing the ID would leak it and
		// split the template per object.
		if head, tail, found := strings.Cut(seg, ":"); found &&
			isIDShaped(head) && tail != "" &&
			!containsSecretShape(tail) && len(tail) <= 64 {
			segments = append(segments, "{id}:"+models.FoldPathSegment(tail))
			continue
		}
		if len([]rune(seg)) > 128 {
			segments = append(segments, "{redacted}")
		} else if models.IsTokenPathSegment(seg) {
			segments = append(segments, "{redacted}")
		} else if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number. Token-shaped segments are not IDs.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg) || models.IsOpaqueIDSegment(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("_", "", "-", "", ".", "", " ", "", "/", "")
var perfReplacer2 = strings.NewReplacer("_", "", "-", "", ".", "", " ", "", "/", "")

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter they
// imitate (2026-12-26 review, cachepoison parity): a
// math-bold "id" evaded the security judgement and a
// math-bold identity/method split grouping.
func foldMathCircled(r rune) (rune, bool) {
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
	}
	return r, false
}

// foldSchemePrefix folds a lookalike scheme spelling
// (fullwidth/math "https") to ASCII so the URL parses
// and groups with the plain spelling.
func foldSchemePrefix(rawURL string) string {
	if i := strings.Index(rawURL, "://"); i > 0 {
		return foldLookalikes(rawURL[:i]) + rawURL[i:]
	}
	return rawURL
}

// contentTypeValues finds the recorded Content-Type records by
// normalised header name: a fullwidth/zero-width name
// spelling must not evade the body-kind judgement in
// either direction (2026-12-26 review). Values carrying
// controls are refused, as models.HeaderValue refuses
// them.
func contentTypeValues(headers []models.HeaderRecord) []string {
	var out []string
	for _, h := range headers {
		if !h.Present || h.Value == "" {
			continue
		}
		name := strings.Map(func(r rune) rune {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				return r
			}
			return -1
		}, strings.ToLower(foldLookalikes(h.Name)))
		if name != "contenttype" {
			continue
		}
		safe := true
		for _, r := range h.Value {
			if (r < 0x20 && r != '\t') || (r >= 0x7f && r <= 0x9f) {
				safe = false
			}
		}
		if safe && strings.TrimSpace(h.Value) != "" {
			out = append(out, h.Value)
		}
	}
	return out
}

// parseAtonIPv4 parses inet_aton IPv4 spellings (127.1,
// 2130706433, 0x7f000001, 0177.0.0.1) for origin
// grouping, so they pool with the dotted form.
func parseAtonIPv4(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		base, digits := 10, part
		switch {
		case len(part) > 2 && (part[:2] == "0x" || part[:2] == "0X"):
			base, digits = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, digits = 8, part[1:]
		}
		v, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return nil, false
		}
		vals[i] = v
	}
	last := vals[len(vals)-1]
	if last >= uint64(1)<<(8*(4-len(vals)+1)) {
		return nil, false
	}
	for _, v := range vals[:len(vals)-1] {
		if v > 255 {
			return nil, false
		}
	}
	addr := last
	for i, v := range vals[:len(vals)-1] {
		addr += v << (8 * (3 - i))
	}
	return net.IPv4(byte(addr>>24), byte(addr>>16),
		byte(addr>>8), byte(addr)), true
}

// decodePunycodeLabel decodes one xn-- label body
// (RFC 3492) for origin grouping; malformed input
// reports false and the label compares as spelled.
func decodePunycodeLabel(input string) (string, bool) {
	if input == "" || len(input) > 59 {
		return "", false
	}
	var output []rune
	idx := 0
	if delim := strings.LastIndex(input, "-"); delim >= 0 {
		for _, r := range input[:delim] {
			if r > 0x7f {
				return "", false
			}
			output = append(output, r)
		}
		idx = delim + 1
	}
	const base, tmin, tmax = 36, 1, 26
	n, i, bias := 128, 0, 72
	for idx < len(input) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if idx >= len(input) {
				return "", false
			}
			c := input[idx]
			idx++
			var digit int
			switch {
			case c >= 'a' && c <= 'z':
				digit = int(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int(c - 'A')
			case c >= '0' && c <= '9':
				digit = int(c-'0') + 26
			default:
				return "", false
			}
			i += digit * w
			if i > 1<<20 {
				return "", false
			}
			tt := tmin
			if k > bias {
				tt = k - bias
				if tt > tmax {
					tt = tmax
				}
			}
			if digit < tt {
				break
			}
			w *= base - tt
			if w > 1<<20 {
				return "", false
			}
		}
		outLen := len(output) + 1
		delta := i - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := 0
		for delta > (base-tmin)*tmax/2 {
			delta /= base - tmin
			k += base
		}
		bias = k + (base-tmin+1)*delta/(delta+38)
		n += i / outLen
		i %= outLen
		if n > 0x10ffff || n >= 0xd800 && n <= 0xdfff || len(output) >= 64 {
			return "", false
		}
		output = append(output, 0)
		copy(output[i+1:], output[i:])
		output[i] = rune(n)
		i++
	}
	return strings.ToLower(string(output)), true
}
