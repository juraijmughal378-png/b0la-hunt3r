// Package secondpath is the second-path inventory over recorded
// traffic: the third extra-session build of 2026-12-07, from the
// round-4 research note
// (hidden_files/research/bola-extra-research-20261207.md §1).
//
// SoundsCode's "Where it hides": the reviewed GET /resource/:id
// route is usually fine; the bugs live on the second path to the
// same data — nested routes, bulk endpoints that accept arrays
// of IDs, exports, search indexes, webhook payloads, admin
// panels that bypass the service layer. "Every ticket that adds
// a new way to read existing data needs its own ownership
// check." The coverage module inventories declared operations,
// but a second-path inventory — the same object family reachable
// through more than one operation — is a different axis, and it
// is offline-measurable from recordings.
//
// For each object ID observed in the recordings, the module
// groups the endpoint templates (METHOD + path with ID-shaped
// segments collapsed) that touched it. A family is one object
// on one collection prefix; the shortest GET detail template is
// the primary path and every other template is a second path,
// classified as nested, bulk, export, search, webhook, admin,
// or other. For each second path the module records whether any
// exchange on it ever returned 401/403/404 — evidence that
// some authorisation check exists on that path at all. A second
// path with no refusal evidence is the signal: the ownership
// check on the primary route may not be replicated there.
//
// Object IDs are extracted from path segments, query-string
// id/*_id values, and JSON request/response bodies under
// id/*_id keys (the ownership extraction rule). Unlike grants,
// the response body IS consulted here: the question is "was
// this object served here", not "what did the caller ask
// for" — a list response serving fifty objects is fifty
// second-path touches, and the response names the objects
// themselves, not a subscription record. Values are never
// recorded, only IDs and template shapes.
//
// Verdicts per family: second_path_checked (every second path
// showed a refusal at least once) / second_path_unchecked (at
// least one second path never showed one). Families seen on a
// single template are counted in the summary only, not
// reported — one path is not a second path.
//
// A flag is a signal, not a finding — exactly the
// xloc/authasym/existoracle/grants rule. The module proves an
// object is reachable through more than one route and whether
// the recordings show any check on the alternate route. It
// cannot prove the alternate route enforces the same ownership
// rule as the primary one: that needs cross-identity probes
// (Week 3 traffic, stopped by the user) and the Week 4 oracle.
// The spec-side half — whether the alternate operation even
// declares the same auth as the primary — is Phase 2 intake,
// not built here.
//
// Guardrails: pure and offline, recorded exchanges only, no
// network I/O, inputs never mutated.
package secondpath

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts.
const (
	VerdictChecked   = "second_path_checked"
	VerdictUnchecked = "second_path_unchecked"
)

// Second-path kinds.
const (
	KindPrimary = "primary"
	KindNested  = "nested"
	KindBulk    = "bulk"
	KindExport  = "export"
	KindSearch  = "search"
	KindWebhook = "webhook"
	KindAdmin   = "admin"
	KindOther   = "other"
)

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

// pathSegments returns the URL path segments of an exchange.
func pathSegments(rawURL string) []string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

// pathTemplate renders a URL path with ID-shaped segments
// collapsed, so /documents/123/export and /documents/456/export
// share one template.
func pathTemplate(rawURL string) string {
	segments := pathSegments(rawURL)
	for i, seg := range segments {
		if isIDShaped(seg) {
			segments[i] = "{id}"
		}
	}
	return "/" + strings.Join(segments, "/")
}

// idCount counts the collapsed ID segments in a template.
func idCount(template string) int {
	return strings.Count(template, "{id}")
}

// objectRef is one (object ID, collection) pair from an exchange.
// The collection is the segment immediately before the ID in
// the path, or the last segment of the path template for a body
// or query ID — a list response and its detail route then share
// one family, which is the point: the list is a second path to
// the same objects.
//
// A body/query ID whose object also has a path-anchored family
// is attributed to that family when exactly one such family
// exists for the ID (see Analyze): a search hit or a webhook
// payload naming document 123 belongs to the documents family,
// not to a family of its own. When the ID is anchored in two
// or more collections (numeric 7 as both a product and an
// order), the attribution is ambiguous and the body/query hit
// stays in its own template family instead of guessing.
type objectRef struct {
	id         string
	collection string
}

// anchoredRefs extracts the object IDs named in the URL path,
// with the collection of each: the single segment immediately
// before the ID. /api/documents/123, /api/admin/documents/123
// and /api/documents/123/comments all name the documents
// family — the admin panel and the sub-resource route are
// second paths to the same objects, which is the point. A
// numeric 7 as a product and as an order stays distinct
// ("products" vs "orders"). These are the firm attributions:
// the path says which collection the object belongs to.
func anchoredRefs(ex models.Exchange) []objectRef {
	seen := map[string]bool{}
	out := []objectRef{}
	segments := pathSegments(ex.URL)
	for i, seg := range segments {
		if !isIDShaped(seg) {
			continue
		}
		collection := "/"
		if i > 0 {
			collection = segments[i-1]
		}
		key := seg + "\x00" + collection
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, objectRef{id: seg, collection: collection})
	}
	return out
}

// floatingRefs extracts the object IDs named anywhere else in
// the exchange — query-string id/*_id values, JSON request-body
// IDs, JSON response-body IDs — with the last segment of the
// path template as their provisional collection. Analyze
// re-attributes them to a path-anchored family when exactly one
// exists for the ID.
func floatingRefs(ex models.Exchange) []objectRef {
	seen := map[string]bool{}
	out := []objectRef{}
	collection := lastSegment(pathTemplate(ex.URL))
	add := func(id string) {
		if id == "" {
			return
		}
		key := id + "\x00" + collection
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, objectRef{id: id, collection: collection})
	}
	if parsed, err := url.Parse(ex.URL); err == nil {
		for key, values := range parsed.Query() {
			lowered := strings.ToLower(key)
			if lowered != "id" && !strings.HasSuffix(lowered, "_id") {
				continue
			}
			for _, v := range values {
				add(v)
			}
		}
	}
	for _, body := range []string{ex.RequestBody, ex.ResponseBody} {
		if body == "" {
			continue
		}
		if parsed, err := jsonx.Parse([]byte(body)); err == nil {
			collectBodyIDs(parsed, collection, &out, seen)
		}
	}
	return out
}

// lastSegment returns the last non-ID segment of a path
// template, or "/" when the template has none. Skipping {id}
// matters: a detail route's response-body IDs belong to the
// collection named before the ID, not to "{id}" itself.
func lastSegment(template string) string {
	segments := strings.Split(strings.Trim(template, "/"), "/")
	for i := len(segments) - 1; i >= 0; i-- {
		if segments[i] != "" && segments[i] != "{id}" {
			return segments[i]
		}
	}
	return "/"
}

// collectBodyIDs walks a parsed JSON value in document order and
// appends ID-shaped values found under id/*_id keys, mirroring
// ownership's idsFromJSON rule (string or integer values). Bare
// UUID strings anywhere in the document are also collected:
// a UUID is an ID by shape alone, whatever key carries it.
func collectBodyIDs(value any, collection string, out *[]objectRef, seen map[string]bool) {
	add := func(id string) {
		if id == "" {
			return
		}
		key := id + "\x00" + collection
		if seen[key] {
			return
		}
		seen[key] = true
		*out = append(*out, objectRef{id: id, collection: collection})
	}
	switch v := value.(type) {
	case *jsonx.Object:
		for _, key := range v.Keys {
			item := v.Values[key]
			lowered := strings.ToLower(key)
			if lowered == "id" || strings.HasSuffix(lowered, "_id") {
				if s, ok := idString(item); ok {
					add(s)
				}
			}
			// An ids/*_ids array names its elements as objects:
			// {"ids": [123, 124]} touches 123 and 124. Without
			// this, a bulk call would never join the family of
			// the objects it acts on.
			if lowered == "ids" || strings.HasSuffix(lowered, "_ids") {
				if arr, ok := item.([]any); ok {
					for _, elem := range arr {
						if s, ok := idString(elem); ok {
							add(s)
						}
					}
				}
			}
			collectBodyIDs(item, collection, out, seen)
		}
	case []any:
		for _, item := range v {
			collectBodyIDs(item, collection, out, seen)
		}
	case string:
		if uuidRe.MatchString(v) {
			add(v)
		}
	}
}

// idString renders a JSON value as an ID candidate when it is a
// string or an integer.
func idString(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case json.Number:
		if _, err := strconv.ParseInt(v.String(), 10, 64); err == nil {
			return v.String(), true
		}
		return "", false
	default:
		return "", false
	}
}

// batchSize returns the largest array of IDs in a request body:
// an array under an `ids` / `*_ids` key, or an array of objects
// each carrying an `id` field. Zero when the body carries no
// ID array — the exchange is not a bulk call.
func batchSize(body string) int {
	if body == "" {
		return 0
	}
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return 0
	}
	best := 0
	var walk func(value any)
	walk = func(value any) {
		switch v := value.(type) {
		case *jsonx.Object:
			for _, key := range v.Keys {
				item := v.Values[key]
				if arr, ok := item.([]any); ok {
					if n := idArrayLen(arr, key); n > best {
						best = n
					}
				}
				walk(item)
			}
		case []any:
			for _, item := range v {
				walk(item)
			}
		}
	}
	walk(parsed)
	return best
}

// idArrayLen counts the IDs in one JSON array: every element an
// ID-shaped scalar under an ids/*_ids key, or every element an
// object with an `id` field. A mixed array (some elements with
// IDs, some without) is not a bulk array — it is a data payload
// that happens to contain an ID.
func idArrayLen(arr []any, key string) int {
	if len(arr) == 0 {
		return 0
	}
	lowered := strings.ToLower(key)
	if lowered == "ids" || strings.HasSuffix(lowered, "_ids") {
		for _, item := range arr {
			if _, ok := idString(item); !ok {
				return 0
			}
		}
		return len(arr)
	}
	count := 0
	for _, item := range arr {
		obj, ok := item.(*jsonx.Object)
		if !ok {
			return 0
		}
		if _, ok := obj.Values["id"]; !ok {
			return 0
		}
		count++
	}
	return count
}

// classifyKind names the shape of a second path from its
// template, method, and whether any exchange on it carried an
// ID array. Bulk wins: a batch call is a second path whatever
// its route looks like. Export, search, and webhook are path
// words; nested is two or more ID segments, or a sub-resource
// segment after the object ID.
func classifyKind(template, method string, bulk bool, searchQuery bool) string {
	if bulk {
		return KindBulk
	}
	segments := strings.Split(strings.TrimPrefix(template, "/"), "/")
	for _, seg := range segments {
		switch seg {
		case "export", "download", "report", "pdf", "csv":
			return KindExport
		case "search", "query":
			return KindSearch
		case "webhook", "webhooks", "hook", "hooks", "callback", "callbacks":
			return KindWebhook
		case "admin", "administrator", "internal", "manage", "management":
			return KindAdmin
		}
	}
	if searchQuery {
		return KindSearch
	}
	if idCount(template) >= 2 {
		return KindNested
	}
	for i, seg := range segments {
		if seg == "{id}" && i+1 < len(segments) {
			return KindNested
		}
	}
	return KindOther
}

// SecondPath is one alternate route to an object family.
type SecondPath struct {
	Template       string
	Kind           string
	Exchanges      int
	Identities     []string
	MaxBatch       int  // bulk only: largest ID array in one request
	PartialSuccess bool // bulk only: a 207 multi-status was observed
	CheckEvidence  bool // a 401/403/404 was observed on this template
}

// Detail explains the second path in one sentence.
func (p SecondPath) Detail(objectID string) string {
	switch p.Kind {
	case KindBulk:
		detail := fmt.Sprintf("bulk %s reaches object %s with up to %d IDs in one request", p.Template, objectID, p.MaxBatch)
		if p.PartialSuccess {
			detail += "; a 207 multi-status was observed, so per-item outcomes are visible"
		} else {
			detail += "; no 207 multi-status was observed, so per-item authorisation outcomes are not visible in the recordings"
		}
		return detail + checkSuffix(p.CheckEvidence)
	case KindNested:
		return fmt.Sprintf("nested %s reaches object %s through a sub-resource route%s", p.Template, objectID, checkSuffix(p.CheckEvidence))
	case KindExport:
		return fmt.Sprintf("export %s reaches object %s through a download/report route%s", p.Template, objectID, checkSuffix(p.CheckEvidence))
	case KindSearch:
		return fmt.Sprintf("search %s reaches object %s through a search route%s", p.Template, objectID, checkSuffix(p.CheckEvidence))
	case KindWebhook:
		return fmt.Sprintf("webhook %s reaches object %s through a callback route%s", p.Template, objectID, checkSuffix(p.CheckEvidence))
	case KindAdmin:
		return fmt.Sprintf("admin %s reaches object %s through an admin/internal route — the panel shape that bypasses the service layer%s", p.Template, objectID, checkSuffix(p.CheckEvidence))
	default:
		return fmt.Sprintf("second path %s reaches object %s through a different route%s", p.Template, objectID, checkSuffix(p.CheckEvidence))
	}
}

func checkSuffix(evidence bool) string {
	if evidence {
		return "; a 401/403/404 was observed on this path, so some check exists there"
	}
	return "; no 401/403/404 was ever observed on this path in the recordings — no evidence the primary route's ownership check is replicated here"
}

// Family is one object reachable through more than one
// endpoint template.
type Family struct {
	ObjectID   string
	Collection string
	Primary    string // "METHOD /path/{id}" of the primary route
	Paths      []SecondPath
	Verdict    string
}

// Detail summarises the family in one sentence.
func (f Family) Detail() string {
	switch f.Verdict {
	case VerdictChecked:
		return fmt.Sprintf("object %s is reachable through %d routes (primary %s); every second path showed a 401/403/404 at least once, so some check exists on each", f.ObjectID, len(f.Paths)+1, f.Primary)
	default:
		return fmt.Sprintf("object %s is reachable through %d routes (primary %s); at least one second path never showed a 401/403/404 in the recordings — no evidence its ownership check matches the primary route", f.ObjectID, len(f.Paths)+1, f.Primary)
	}
}

// templateStats accumulates the observations for one template
// within one family.
type templateStats struct {
	method         string
	template       string
	firstSeen      int
	idSegments     int
	exchanges      int
	identities     map[string]bool
	identityOrder  []string
	maxBatch       int
	partialSuccess bool
	checkEvidence  bool
	searchQuery    bool
}

// Analyze inventories the object families reachable through
// more than one endpoint template, in first-seen (chronological)
// order. Families seen on a single template are counted by the
// caller from the summary, not returned.
//
// Attribution runs in two passes. The first pass collects the
// path-anchored families for every object ID. The second pass
// attributes each body/query ID to the single anchored family
// for that ID when exactly one exists; when the ID is anchored
// in two or more collections, or in none, the hit stays in its
// own template family. An exchange that touches one family
// through several refs (path ID and response ID together) is
// counted once per family.
func Analyze(exchanges []models.Exchange) []Family {
	// Pass 1: anchored collections per object ID.
	anchored := map[string]map[string]bool{}
	for _, ex := range exchanges {
		for _, ref := range anchoredRefs(ex) {
			if anchored[ref.id] == nil {
				anchored[ref.id] = map[string]bool{}
			}
			anchored[ref.id][ref.collection] = true
		}
	}

	// familyKey -> template -> stats, plus first-seen order.
	type familyBuild struct {
		objectID   string
		collection string
		firstSeen  int
		templates  map[string]*templateStats
		order      []string
	}
	families := map[string]*familyBuild{}
	familyOrder := []string{}

	for i, ex := range exchanges {
		method := strings.ToUpper(ex.Method)
		template := method + " " + pathTemplate(ex.URL)
		batch := batchSize(ex.RequestBody)
		searchQuery := false
		if parsed, err := url.Parse(ex.URL); err == nil {
			for key := range parsed.Query() {
				lowered := strings.ToLower(key)
				if lowered == "q" || lowered == "query" || lowered == "search" {
					searchQuery = true
				}
			}
		}
		// Distinct family keys this exchange touches.
		keys := []string{}
		seenKey := map[string]bool{}
		addKey := func(id, collection string) {
			key := id + "\x00" + collection
			if seenKey[key] {
				return
			}
			seenKey[key] = true
			keys = append(keys, key)
		}
		for _, ref := range anchoredRefs(ex) {
			addKey(ref.id, ref.collection)
		}
		for _, ref := range floatingRefs(ex) {
			collection := ref.collection
			if cols := anchored[ref.id]; len(cols) == 1 {
				for c := range cols {
					collection = c
				}
			}
			addKey(ref.id, collection)
		}
		for _, key := range keys {
			parts := strings.SplitN(key, "\x00", 2)
			objectID, collection := parts[0], parts[1]
			fb, ok := families[key]
			if !ok {
				fb = &familyBuild{
					objectID:   objectID,
					collection: collection,
					firstSeen:  i,
					templates:  map[string]*templateStats{},
				}
				families[key] = fb
				familyOrder = append(familyOrder, key)
			}
			st, ok := fb.templates[template]
			if !ok {
				st = &templateStats{
					method:     method,
					template:   template,
					firstSeen:  i,
					idSegments: idCount(pathTemplate(ex.URL)),
					identities: map[string]bool{},
				}
				fb.templates[template] = st
				fb.order = append(fb.order, template)
			}
			st.exchanges++
			if !st.identities[ex.IdentityLabel] {
				st.identities[ex.IdentityLabel] = true
				st.identityOrder = append(st.identityOrder, ex.IdentityLabel)
			}
			if batch > st.maxBatch {
				st.maxBatch = batch
			}
			if ex.Status == 207 {
				st.partialSuccess = true
			}
			if ex.Status == 401 || ex.Status == 403 || ex.Status == 404 {
				st.checkEvidence = true
			}
			if searchQuery {
				st.searchQuery = true
			}
		}
	}

	out := []Family{}
	for _, key := range familyOrder {
		fb := families[key]
		if len(fb.templates) < 2 {
			continue
		}
		// Primary: prefer GET, then fewest ID segments, then
		// shortest path, then first seen. The detail route is
		// the route the review already covers.
		primary := ""
		for _, tmpl := range fb.order {
			st := fb.templates[tmpl]
			if primary == "" {
				primary = tmpl
				continue
			}
			cur := fb.templates[primary]
			if betterPrimary(st, cur) {
				primary = tmpl
			}
		}
		family := Family{
			ObjectID:   fb.objectID,
			Collection: fb.collection,
			Primary:    primary,
			Verdict:    VerdictChecked,
		}
		for _, tmpl := range fb.order {
			if tmpl == primary {
				continue
			}
			st := fb.templates[tmpl]
			kind := classifyKind(pathTemplateFromMethodTemplate(tmpl), st.method, st.maxBatch > 0, st.searchQuery)
			p := SecondPath{
				Template:       tmpl,
				Kind:           kind,
				Exchanges:      st.exchanges,
				Identities:     st.identityOrder,
				MaxBatch:       st.maxBatch,
				PartialSuccess: st.partialSuccess,
				CheckEvidence:  st.checkEvidence,
			}
			if !st.checkEvidence {
				family.Verdict = VerdictUnchecked
			}
			family.Paths = append(family.Paths, p)
		}
		out = append(out, family)
	}
	return out
}

// betterPrimary reports whether candidate should replace current
// as the primary route. The detail shape wins first — a GET with
// exactly one ID segment — then any GET, then fewer ID segments,
// then shorter path, then earlier first-seen. Without the detail
// shape first, a list route (zero ID segments) would beat the
// detail route it lists.
func betterPrimary(candidate, current *templateStats) bool {
	rank := func(st *templateStats) int {
		if st.method == "GET" && st.idSegments == 1 {
			return 0
		}
		if st.method == "GET" {
			return 1
		}
		return 2
	}
	if rank(candidate) != rank(current) {
		return rank(candidate) < rank(current)
	}
	if candidate.idSegments != current.idSegments {
		return candidate.idSegments < current.idSegments
	}
	if len(candidate.template) != len(current.template) {
		return len(candidate.template) < len(current.template)
	}
	return candidate.firstSeen < current.firstSeen
}

// pathTemplateFromMethodTemplate strips the "METHOD " prefix from
// a stored template key.
func pathTemplateFromMethodTemplate(tmpl string) string {
	if idx := strings.Index(tmpl, " "); idx >= 0 {
		return tmpl[idx+1:]
	}
	return tmpl
}
