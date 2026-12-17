// Package massassign is the mass-assignment prober: property-level
// authorisation (BOPLA) (Go port).
//
// OWASP API3:2023 covers the property level of authorisation: an API
// can enforce object-level checks correctly and still let a caller
// write properties the server should own — `role`, `is_admin`,
// `balance` — when it binds the whole request body onto the stored
// object (mass assignment, CWE-915).
//
// The prober tests exactly that, with the project's canary
// discipline applied to properties instead of objects:
//
// 1. Take a recorded update (POST/PUT/PATCH with a JSON body) that
// an identity made against its own object.
// 2. For each candidate privileged property, resend the update with
// that property injected, carrying a unique planted value.
// 3. Re-read the object as the same identity and compare: the
// verdict is "stored" only if the planted value actually persisted.
//
// The verdict is a deterministic re-read comparison — no similarity
// scoring, no LLM. A lenient 2xx that stored nothing is
// "not_stored", never a finding. Only the identity's own objects
// are ever written to: the update exchange must belong to the
// recorder's identity, and every request goes through the Recorder,
// so the scope guard runs before any traffic. What this module
// returns are verified probe outcomes; whether a "stored" outcome
// becomes a Finding is the Oracle's call (Week 4), under the same
// reproduction rule as every other class.
//
// Mirrors b0la_hunt3r/massassign.py.
package massassign

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"reflect"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
)

// updateMethods are the HTTP methods a recorded update may use.
var updateMethods = map[string]bool{"POST": true, "PUT": true, "PATCH": true}

// maxLookupDepth bounds how deep field lookup descends into nested
// JSON.
const maxLookupDepth = 4

// Candidate privileged properties, grouped by the type of value a
// binder would have to accept. String fields get the run's unique
// marker as their planted value; boolean fields get True; numeric
// fields get a distinctive number derived from the marker.
var (
	stringFields = []string{"role", "status", "plan", "tier", "account_type", "accountType", "user_type", "userType", "owner_id", "ownerId", "tenant_id", "tenantId"}
	boolFields   = []string{"is_admin", "isAdmin", "admin", "verified", "is_verified", "isVerified", "is_staff", "isStaff", "is_superuser", "isSuperuser"}
	numberFields = []string{"balance", "credit", "discount", "discount_percentage", "discountPercentage", "price"}
)

// NewRunMarker returns a short unique marker identifying one
// prober run, e.g. 'b0la-9f3ac21e'. Planted string values carry it,
// so a value found on re-read can only have come from this run's
// injection.
func NewRunMarker() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failing is unrecoverable; fall back to a
		// zero marker rather than a predictable one.
		return "b0la-0000000000000000"
	}
	return "b0la-" + hex.EncodeToString(b[:])
}

// DefaultProbes returns the default candidate privileged
// properties for one run.
//
// String values are the run marker itself; the numeric value is a
// distinctive integer derived from the marker, so every planted
// value is unique to the run and recognisable on re-read.
func DefaultProbes(runMarker string) []models.PropertyProbe {
	probes := make([]models.PropertyProbe, 0, len(stringFields)+len(boolFields)+len(numberFields))
	for _, field := range stringFields {
		probes = append(probes, models.PropertyProbe{Field: field, PlantedValue: runMarker})
	}
	for _, field := range boolFields {
		probes = append(probes, models.PropertyProbe{Field: field, PlantedValue: true})
	}
	suffix := runMarker
	if i := strings.LastIndex(runMarker, "-"); i >= 0 {
		suffix = runMarker[i+1:]
	}
	// Unsigned: a 16-hex-digit marker suffix overflows a
	// signed parse for half of all markers, which used to
	// collapse the numeric plant to a constant (wave 41).
	hexValue, err := strconv.ParseUint(suffix, 16, 64)
	if err != nil {
		hexValue = 0
	}
	number := 700000 + int(hexValue%99999)
	for _, field := range numberFields {
		probes = append(probes, models.PropertyProbe{Field: field, PlantedValue: number})
	}
	return probes
}

// ValuesEqual is the strict comparison of a planted value against
// a re-read value.
//
// Booleans only equal booleans (in Python `True == 1`, and a JSON
// `1` must not confirm a planted `true`); ints and floats compare
// numerically (JSON may return either for the same stored number);
// everything else uses plain equality.
func ValuesEqual(planted, found any) bool {
	return valuesEqualDepth(planted, found, 32)
}

func valuesEqualDepth(planted, found any, depth int) bool {
	plantedBool, plantedIsBool := planted.(bool)
	foundBool, foundIsBool := found.(bool)
	if plantedIsBool || foundIsBool {
		return plantedIsBool && foundIsBool && plantedBool == foundBool
	}
	if isNumber(planted) && isNumber(found) {
		return numbersEqual(planted, found)
	}
	if depth <= 0 {
		return reflect.DeepEqual(planted, found)
	}
	// Composite planted values compare element-wise, so a
	// numeric element matches its json.Number re-read form
	// (wave 41).
	if plantedSlice, ok := planted.([]any); ok {
		foundSlice, ok := found.([]any)
		if !ok || len(plantedSlice) != len(foundSlice) {
			return false
		}
		for i := range plantedSlice {
			if !valuesEqualDepth(plantedSlice[i], foundSlice[i], depth-1) {
				return false
			}
		}
		return true
	}
	plantedMap, plantedIsMap := asStringMap(planted)
	foundMap, foundIsMap := asStringMap(found)
	if plantedIsMap || foundIsMap {
		if !plantedIsMap || !foundIsMap || len(plantedMap) != len(foundMap) {
			return false
		}
		for key, value := range plantedMap {
			other, ok := foundMap[key]
			if !ok || !valuesEqualDepth(value, other, depth-1) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(planted, found)
}

func asStringMap(value any) (map[string]any, bool) {
	switch v := value.(type) {
	case map[string]any:
		return v, true
	case *jsonx.Object:
		return v.Values, true
	default:
		return nil, false
	}
}

func isNumber(v any) bool {
	switch v.(type) {
	case json.Number, int, int64, float64:
		return true
	default:
		return false
	}
}

func numbersEqual(a, b any) bool {
	ar, aOK := new(big.Rat).SetString(numberString(a))
	br, bOK := new(big.Rat).SetString(numberString(b))
	if aOK && bOK {
		return ar.Cmp(br) == 0
	}
	return fmt.Sprintf("%v", a) == fmt.Sprintf("%v", b)
}

func numberString(v any) string {
	switch n := v.(type) {
	case json.Number:
		return n.String()
	case int:
		return strconv.Itoa(n)
	case int64:
		return strconv.FormatInt(n, 10)
	case float64:
		return strconv.FormatFloat(n, 'g', -1, 64)
	}
	return fmt.Sprintf("%v", v)
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(n.String(), 64)
		return f, err == nil
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	default:
		// Unreachable by design: callers pass json.Number
		// or a Go numeric type (int/int64/float64); no
		// other type reaches it. Kept as a defensive
		// return, not faked with a test.
		return 0, false
	}
}

// lookup finds field in a parsed JSON value: the value itself if
// it is a dict holding the field, else a depth-limited walk through
// nested dicts and lists (responses commonly wrap the object, e.g.
// {"data": {...}} or {"user": {...}}). It returns (found, value).
func lookup(value any, field string, depth int) (bool, any) {
	switch v := value.(type) {
	case *jsonx.Object:
		if item, ok := v.Values[field]; ok {
			return true, item
		}
		// Case-variant spelling of the same property
		// (Role vs role): many binders fold case, so the
		// re-read proof must too (wave 41). Exact match
		// above wins; Keys order keeps this deterministic.
		for _, key := range v.Keys {
			if strings.EqualFold(key, field) {
				return true, v.Values[key]
			}
		}
		// One wrapper level only ({"data": {...}}): a
		// deeper echo (audit.last_request.role) is a log
		// of the request, not stored state.
		if depth < 2 {
			for _, key := range v.Keys {
				if !wrapperKeys[strings.ToLower(key)] {
					continue
				}
				if found, result := lookup(v.Values[key], field, depth+1); found {
					return true, result
				}
			}
		}
	case []any:
		// Only the first element can be the probed
		// object; a sibling's field proves nothing.
		if depth <= 2 && len(v) > 0 {
			return lookup(v[0], field, depth+1)
		}
	}
	return false, nil
}

// parseJSONObject parses a body as a JSON object; it returns nil
// if the body is not one.
func parseJSONObject(body string) *jsonx.Object {
	parsed, err := jsonx.Parse([]byte(body))
	if err != nil {
		return nil
	}
	obj, ok := parsed.(*jsonx.Object)
	if !ok {
		return nil
	}
	return obj
}

// pythonRepr renders a JSON value the way Python's repr does
// (used in "not_stored" details).
func pythonRepr(value any) string {
	switch v := value.(type) {
	case nil:
		return "None"
	case bool:
		if v {
			return "True"
		}
		return "False"
	case string:
		return "'" + strings.ReplaceAll(v, "'", "\\'") + "'"
	case json.Number:
		return v.String()
	case *jsonx.Object:
		parts := make([]string, 0, len(v.Keys))
		for _, key := range v.Keys {
			parts = append(parts, pythonRepr(key)+": "+pythonRepr(v.Values[key]))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, pythonRepr(item))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	default:
		return fmt.Sprintf("%v", v)
	}
}

// MassAssignProber probes one identity's own update endpoints for
// mass assignment.
//
// Bound to a single Recorder; every request (injected updates and
// verification re-reads alike) is sent through it, so each is
// scope-checked and recorded under that identity.
type MassAssignProber struct {
	recorder *recorder.Recorder
}

// NewMassAssignProber returns a prober bound to the given recorder.
func NewMassAssignProber(r *recorder.Recorder) *MassAssignProber {
	return &MassAssignProber{recorder: r}
}

// Probe runs the probes against update's endpoint.
//
// update is a recorded POST/PUT/PATCH exchange with a JSON object
// body, made by this prober's identity against its own object.
// rereadURL is a GET endpoint that returns that object as JSON —
// the verification channel. One PropertyProbeResult is returned
// per probe, in probe order.
//
// It returns an error when the inputs cannot support a verified
// verdict: the exchange belongs to a different identity, the
// method is not an update method, either body is not a JSON
// object, or the baseline re-read does not return the object with
// status 200. An out-of-scope URL returns an *OutOfScopeError via
// the Recorder before any traffic.
func (p *MassAssignProber) Probe(update models.Exchange, rereadURL string, probes []models.PropertyProbe) ([]models.PropertyProbeResult, error) {
	if strings.TrimSpace(update.IdentityLabel) != strings.TrimSpace(p.recorder.IdentityLabel()) {
		return nil, fmt.Errorf(
			"Exchange belongs to '%s', but this prober is bound to '%s'. "+
				"Mass-assignment probes only ever write to the identity's own objects.",
			update.IdentityLabel, p.recorder.IdentityLabel())
	}
	update.Method = strings.ToUpper(strings.TrimSpace(update.Method))
	if !updateMethods[update.Method] {
		return nil, fmt.Errorf(
			"Mass-assignment probes need an update exchange (POST/PUT/PATCH), got %s.",
			update.Method)
	}
	baseBody := parseJSONObject(update.RequestBody)
	if baseBody == nil {
		return nil, fmt.Errorf("Update exchange request body is not a JSON object.")
	}
	if probes == nil {
		probes = DefaultProbes(NewRunMarker())
	}
	// Baseline first: an out-of-scope re-read must raise
	// *OutOfScopeError from the Recorder before any
	// traffic (pinned), and the Recorder exposes no scope
	// pre-check this package could call instead. The
	// origin check below still runs before any update
	// traffic, so a cross-origin object can never confirm
	// a verdict (wave 41 note).
	baseline, err := p.reread(rereadURL)
	if err != nil {
		return nil, err
	}
	if !sameOrigin(update.URL, rereadURL) {
		return nil, fmt.Errorf("Re-read URL is a different origin from the update URL; it cannot verify this object.")
	}
	results := make([]models.PropertyProbeResult, 0, len(probes))
	seenProbes := map[string]bool{}
	for _, probe := range probes {
		probe.Field = strings.TrimSpace(probe.Field)
		probeKey := strings.ToLower(probe.Field) + "\x00" + fmt.Sprintf("%#v", probe.PlantedValue)
		if probe.Field == "" || seenProbes[probeKey] {
			results = append(results, models.PropertyProbeResult{
				Field: probe.Field, PlantedValue: probe.PlantedValue,
				Verdict: "inconclusive",
				Detail:  "Blank or duplicate probe skipped; no injection sent.",
			})
			continue
		}
		seenProbes[probeKey] = true
		result, after, err := p.probeOne(update, baseBody, rereadURL, baseline, probe)
		if err != nil {
			return nil, err
		}
		// Refresh the baseline from the post-probe re-read:
		// a value mirrored server-side by an earlier probe
		// must not be claimed as stored by a later one
		// (wave 41).
		if after != nil {
			baseline = after
		}
		results = append(results, result)
	}
	return results, nil
}

// reread GETs the object and returns it parsed; it returns an
// error if the response cannot serve as a verification channel.
func (p *MassAssignProber) reread(rereadURL string) (*jsonx.Object, error) {
	exchange, err := p.recorder.Request("GET", rereadURL, nil, "")
	if err != nil {
		return nil, err
	}
	if exchange.Status != 200 {
		return nil, fmt.Errorf(
			"Re-read of %s returned %d, not 200; probe verdicts would be unverifiable.",
			models.RedactURL(rereadURL), exchange.Status)
	}
	parsed := parseJSONObject(exchange.ResponseBody)
	if parsed == nil {
		return nil, fmt.Errorf("Re-read of %s did not return a JSON object.", models.RedactURL(rereadURL))
	}
	return parsed, nil
}

func (p *MassAssignProber) probeOne(update models.Exchange, baseBody *jsonx.Object, rereadURL string, baseline *jsonx.Object, probe models.PropertyProbe) (models.PropertyProbeResult, *jsonx.Object, error) {
	// Case-variant spelling in the legitimate body is the
	// same writable property (wave 41).
	legit := false
	for _, key := range baseBody.Keys {
		if strings.EqualFold(key, probe.Field) {
			legit = true
		}
	}
	if legit {
		return models.PropertyProbeResult{
			Field: probe.Field, PlantedValue: probe.PlantedValue,
			Verdict: "inconclusive",
			Detail:  "Field is already in the legitimate update body; the client may write it, so storage proves nothing.",
		}, nil, nil
	}
	if foundAtBaseline, baselineValue := lookup(baseline, probe.Field, 0); foundAtBaseline && ValuesEqual(probe.PlantedValue, baselineValue) {
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: 0,
			Verdict:      "inconclusive",
			Detail:       "Field already held the planted value at baseline.",
		}, nil, nil
	}
	body := &jsonx.Object{Keys: append([]string{}, baseBody.Keys...), Values: make(map[string]any, len(baseBody.Values)+1)}
	for _, key := range baseBody.Keys {
		body.Values[key] = baseBody.Values[key]
	}
	if _, ok := body.Values[probe.Field]; !ok {
		body.Keys = append(body.Keys, probe.Field)
	}
	body.Values[probe.Field] = probe.PlantedValue
	sent, err := p.recorder.Request(update.Method, update.URL,
		map[string]string{"Content-Type": "application/json"}, jsonx.Dumps(body))
	if err != nil {
		return models.PropertyProbeResult{}, nil, err
	}
	if sent.Status >= 500 {
		// A 5xx update may or may not have stored before
		// failing: inconclusive, never a clean rejection
		// (wave 41).
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "inconclusive",
			Detail:       fmt.Sprintf("Update returned status %d; storage cannot be judged.", sent.Status),
		}, nil, nil
	}
	if sent.Status >= 400 {
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "rejected",
			Detail:       fmt.Sprintf("Update refused with status %d.", sent.Status),
		}, nil, nil
	}
	after, err := p.reread(rereadURL)
	if err != nil {
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "inconclusive",
			Detail:       err.Error(),
		}, nil, nil
	}
	if found, value := lookup(after, probe.Field, 0); found && ValuesEqual(probe.PlantedValue, value) {
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "stored",
			Detail:       "Planted value present on re-read.",
		}, after, nil
	} else {
		detail := "Planted value absent on re-read."
		if found {
			detail = "Re-read shows a different value, not the planted value (value not recorded)."
			_ = value
		}
		return models.PropertyProbeResult{
			Field:        probe.Field,
			PlantedValue: probe.PlantedValue,
			UpdateStatus: sent.Status,
			Verdict:      "not_stored",
			Detail:       detail,
		}, after, nil
	}
}

func sameOrigin(a, b string) bool {
	pa, err1 := url.Parse(a)
	pb, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	// Default-port and trailing-dot spellings name the
	// same origin; a non-default port does not (wave 41).
	origin := func(u *url.URL) string {
		scheme := strings.ToLower(u.Scheme)
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		port := u.Port()
		if port == "" {
			switch scheme {
			case "http":
				port = "80"
			case "https":
				port = "443"
			}
		}
		return scheme + "://" + host + ":" + port
	}
	return origin(pa) == origin(pb)
}

var wrapperKeys = map[string]bool{
	"data": true, "user": true, "result": true, "item": true,
	"items": true, "object": true, "profile": true, "account": true,
}
