// Package exposure is the excessive data exposure detector
// (OWASP API3:2023, read side) (Go port).
//
// The mass-assignment prober (massassign) covers the API3 write
// side — privileged properties stored on update. This module
// covers the read side: a response that returns fields the API
// never declares, or fields whose names mark them as credentials
// or secrets.
//
// The check is deterministic and passive: it runs offline over
// Recorder exports, diffing each 2xx JSON response against the
// operation's declared response schema in the OpenAPI spec (the
// same spec coverage inventories). No new requests are made, no
// value is ever stored or printed — findings name the field path
// only, so a leaked hash or token can never land in a report.
//
// Two finding kinds:
//
// - undeclared_field — the field is present in a response but
// absent from the operation's declared response schema. Only
// reported when the spec actually declares a schema for that
// operation and status; operations without a schema are reported
// as declared=nil (unknown, not clean).
// - sensitive_field — the field's name marks it as sensitive
// (password, token, pincode, … — see SensitiveNameTokens),
// whether or not the spec declares it. A declared sensitive field
// is "exposed by design"; an undeclared one is both kinds at once
// and is reported as two findings.
//
// Field names are matched on whole tokens (snake_case parts and
// camelCase humps), so author never trips the auth token and
// shipping never trips pin.
//
// Mirrors b0la_hunt3r/exposure.py.
package exposure

import (
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/coverage"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// SensitiveNameTokens are field-name tokens that mark a value as
// sensitive. Matched against whole tokens of a field name (split
// on _/- and camelCase humps), never as substrings — so "author"
// and "shipping" stay clean.
var SensitiveNameTokens = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "secret": true,
	"token": true, "apikey": true, "ssn": true, "cvv": true,
	"cvc": true, "pincode": true, "pin": true, "otp": true,
	"hash": true, "salt": true, "privatekey": true,
	"creditcard": true, "cardnumber": true, "iban": true,
}

// FieldNameTokens splits a JSON field name into lowercase tokens.
//
// "apiKey" -> ["api", "key"]; "card_number" -> ["card", "number"];
// "pincode" -> ["pincode"].
func FieldNameTokens(name string) []string {
	tokens := []string{}
	var current strings.Builder
	flush := func() {
		if current.Len() > 0 {
			tokens = append(tokens, strings.ToLower(current.String()))
			current.Reset()
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			current.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			// CamelCase hump: split before an uppercase letter
			// preceded by a lowercase letter or digit (Python:
			// (?<=[a-z0-9])(?=[A-Z])).
			if i > 0 {
				prev := runes[i-1]
				if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' {
					flush()
				}
			}
			current.WriteRune(r)
		default:
			// Any other character is a separator.
			flush()
		}
	}
	flush()
	return tokens
}

// IsSensitiveName reports whether a field name's tokens mark it
// as sensitive.
//
// "api" + "key" together count (api_key), as does a bare token;
// "author" and "shipping" do not match anything in the sensitive
// set.
func IsSensitiveName(name string) bool {
	tokens := FieldNameTokens(name)
	for _, tok := range tokens {
		if SensitiveNameTokens[tok] {
			return true
		}
	}
	// Adjacent-token pairs whose concatenated form is in
	// the sensitive set: api_key, private_key,
	// credit_card, card_number (and camelCase spellings,
	// which tokenise the same way).
	for i := 0; i+1 < len(tokens); i++ {
		if SensitiveNameTokens[tokens[i]+tokens[i+1]] {
			return true
		}
	}
	return false
}

// ResponseSchema returns the declared JSON response schema for
// one operation + status.
//
// It looks up the operation in the raw spec (SpecOperations drops
// the response bodies), trying the exact status, then "2xx", then
// "default". It returns nil when the operation or the response
// declares no application/json schema — the caller then treats
// declared-ness as unknown, not clean.
func ResponseSchema(spec map[string]any, operation models.Operation, status int) map[string]any {
	paths, _ := spec["paths"].(map[string]any)
	item, _ := paths[operation.Path].(map[string]any)
	details, _ := item[strings.ToLower(operation.Method)].(map[string]any)
	if details == nil {
		return nil
	}
	responses, _ := details["responses"].(map[string]any)
	for _, key := range []string{strconv.Itoa(status), "2xx", "default"} {
		entry, _ := responses[key].(map[string]any)
		if entry == nil {
			continue
		}
		content, _ := entry["content"].(map[string]any)
		for _, media := range []string{"application/json", "application/*+json"} {
			mediaMap, _ := content[media].(map[string]any)
			if schema, ok := mediaMap["schema"].(map[string]any); ok {
				return schema
			}
		}
	}
	return nil
}

// resolve follows local $refs (#/components/schemas/<Name>) with a
// cycle guard; anything else is returned as-is.
func resolve(schema map[string]any, components map[string]any, seen map[string]bool) map[string]any {
	ref, _ := schema["$ref"].(string)
	if strings.HasPrefix(ref, "#/components/schemas/") {
		name := ref[strings.LastIndex(ref, "/")+1:]
		if seen[name] {
			return map[string]any{}
		}
		target, _ := components[name].(map[string]any)
		if target == nil {
			return map[string]any{}
		}
		seen[name] = true
		return resolve(target, components, seen)
	}
	return schema
}

// FieldPair is one (containing-path, field name) pair.
type FieldPair struct {
	Path string
	Name string
}

// DeclaredFieldPairs returns every (containing-path, field name)
// the schema declares.
//
// Paths mirror the response JSON: "" for the root object, "user"
// for fields of a nested user object, "[*]" for fields of array
// elements. allOf merges, oneOf / anyOf union — a field declared
// by any branch counts as declared, because the server may
// legitimately return it.
func DeclaredFieldPairs(schema map[string]any, components map[string]any) map[FieldPair]bool {
	pairs := make(map[FieldPair]bool)
	var walk func(node map[string]any, path string)
	walk = func(node map[string]any, path string) {
		node = resolve(node, components, make(map[string]bool))
		if node == nil {
			return
		}
		for _, key := range []string{"allOf", "oneOf", "anyOf"} {
			branches, _ := node[key].([]any)
			for _, branch := range branches {
				if branchMap, ok := branch.(map[string]any); ok {
					walk(branchMap, path)
				}
			}
		}
		if node["type"] == "array" {
			if items, ok := node["items"].(map[string]any); ok {
				child := "[*]"
				if path != "" {
					child = path + "[*]"
				}
				walk(items, child)
			}
			return
		}
		properties, _ := node["properties"].(map[string]any)
		if properties == nil {
			return
		}
		for name, subschema := range properties {
			pairs[FieldPair{path, name}] = true
			if subMap, ok := subschema.(map[string]any); ok {
				child := name
				if path != "" {
					child = path + "." + name
				}
				walk(subMap, child)
			}
		}
	}
	walk(schema, "")
	return pairs
}

// ResponseFieldPairs returns every (containing-path, field name)
// in a parsed JSON body, in document order. Paths mirror
// DeclaredFieldPairs.
func ResponseFieldPairs(body any) []FieldPair {
	pairs := []FieldPair{}
	var walk func(node any, path string)
	walk = func(node any, path string) {
		switch v := node.(type) {
		case *jsonx.Object:
			for _, name := range v.Keys {
				pairs = append(pairs, FieldPair{path, name})
				child := name
				if path != "" {
					child = path + "." + name
				}
				walk(v.Values[name], child)
			}
		case []any:
			child := "[*]"
			if path != "" {
				child = path + "[*]"
			}
			for _, item := range v {
				walk(item, child)
			}
		}
	}
	walk(body, "")
	return pairs
}

// ExposureReport is the outcome of scanning a set of exchanges.
//
// Findings are deduplicated by (operation, field path, kind);
// Identities on a finding lists every identity whose traffic
// showed the field, and Occurrences counts the exchanges. Scanned
// counts 2xx JSON responses examined; SkippedNonJSON /
// SkippedNon2xx count the exchanges the scan could not judge,
// and OperationsWithoutSchema names the (method, path) pairs whose
// responses the spec does not describe at all.
type ExposureReport struct {
	Findings                []models.ExposureFinding
	Scanned                 int
	SkippedNonJSON          int
	SkippedNon2xx           int
	OperationsWithoutSchema []string
}

// ScanExchanges scans recorded exchanges for excessive data
// exposure.
//
// With a spec, undeclared fields are flagged wherever the spec
// declares a response schema, and the sensitive-name scan runs
// everywhere. Without a spec (spec is nil) only the
// sensitive-name scan runs and every finding has Declared nil.
func ScanExchanges(exchanges []models.Exchange, spec map[string]any) ExposureReport {
	var operations []models.Operation
	if spec != nil {
		operations = coverage.SpecOperations(spec)
	}
	components := map[string]any{}
	if spec != nil {
		if comps, ok := spec["components"].(map[string]any); ok {
			if schemas, ok := comps["schemas"].(map[string]any); ok {
				components = schemas
			}
		}
	}
	report := ExposureReport{
		Findings:                []models.ExposureFinding{},
		OperationsWithoutSchema: []string{},
	}
	dedup := make(map[[3]string]*models.ExposureFinding)
	noSchema := make(map[string]bool)

	for _, exchange := range exchanges {
		if exchange.Status < 200 || exchange.Status >= 300 {
			report.SkippedNon2xx++
			continue
		}
		body, err := jsonx.Parse([]byte(exchange.ResponseBody))
		if err != nil {
			report.SkippedNonJSON++
			continue
		}
		report.Scanned++

		var operation *models.Operation
		if len(operations) > 0 {
			operation = coverage.OperationForURL(operations, exchange.Method, exchange.URL)
		}
		opLabel := "unknown"
		if operation != nil {
			opLabel = operation.Method + " " + operation.Path
		}
		var declared map[FieldPair]bool
		if spec != nil && operation != nil {
			schema := ResponseSchema(spec, *operation, exchange.Status)
			if schema == nil {
				noSchema[opLabel] = true
			} else {
				declared = DeclaredFieldPairs(schema, components)
			}
		}

		for _, pair := range ResponseFieldPairs(body) {
			fieldPath := pair.Name
			if pair.Path != "" {
				fieldPath = pair.Path + "." + pair.Name
			}
			if declared != nil && !declared[pair] {
				addFinding(dedup, exchange, opLabel, fieldPath, "undeclared_field", boolPtr(false))
			}
			if IsSensitiveName(pair.Name) {
				var declaredFlag *bool
				if declared != nil {
					declaredFlag = boolPtr(declared[pair])
				}
				addFinding(dedup, exchange, opLabel, fieldPath, "sensitive_field", declaredFlag)
			}
		}
	}

	findings := make([]models.ExposureFinding, 0, len(dedup))
	for _, finding := range dedup {
		findings = append(findings, *finding)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Operation != findings[j].Operation {
			return findings[i].Operation < findings[j].Operation
		}
		if findings[i].FieldPath != findings[j].FieldPath {
			return findings[i].FieldPath < findings[j].FieldPath
		}
		return findings[i].Kind < findings[j].Kind
	})
	report.Findings = findings
	for label := range noSchema {
		report.OperationsWithoutSchema = append(report.OperationsWithoutSchema, label)
	}
	sort.Strings(report.OperationsWithoutSchema)
	return report
}

func boolPtr(b bool) *bool { return &b }

func addFinding(dedup map[[3]string]*models.ExposureFinding, exchange models.Exchange, operation, fieldPath, kind string, declared *bool) {
	key := [3]string{operation, fieldPath, kind}
	existing, ok := dedup[key]
	if !ok {
		dedup[key] = &models.ExposureFinding{
			IdentityLabel: exchange.IdentityLabel,
			Method:        exchange.Method,
			URL:           exchange.URL,
			Operation:     operation,
			FieldPath:     fieldPath,
			Kind:          kind,
			Declared:      declared,
			Identities:    []string{exchange.IdentityLabel},
			Occurrences:   1,
		}
		return
	}
	existing.Occurrences++
	found := false
	for _, label := range existing.Identities {
		if label == exchange.IdentityLabel {
			found = true
			break
		}
	}
	if !found {
		existing.Identities = append(existing.Identities, exchange.IdentityLabel)
		sort.Strings(existing.Identities)
	}
}
