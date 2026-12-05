// Package recorder is the per-identity traffic capture (Go port).
//
// One Recorder is bound to one Identity. It owns an HTTP client
// pre-loaded with that identity's auth headers and cookies; sessions
// of different identities are never mixed, and every recorded
// Exchange carries the label of the identity that produced it.
//
// Every request is scope-checked through scope.Scope *before* any
// traffic is sent — an out-of-scope URL returns an
// *OutOfScopeError and nothing is recorded. The recording can be
// exported as HAR-like JSON for offline ownership building and
// benchmarking; auth material (headers, cookies) is never written
// to the export. Traffic captured elsewhere (a real browser, Burp,
// mitmproxy) enters through LoadHar, which converts a HAR 1.2 file
// into the same Exchange shape — headers and cookies from the
// capture are dropped by construction, never imported.
//
// Mirrors b0la_hunt3r/recorder.py.
package recorder

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// exchangeFields is the exact field set an export carries —
// nothing else, so no auth material can leak into a recording file.
var exchangeFields = []string{
	"identity_label",
	"method",
	"url",
	"status",
	"request_body",
	"response_body",
}

// Recorder records one identity's HTTP traffic as Exchange values.
type Recorder struct {
	identity  models.Identity
	scope     *scope.Scope
	client    *http.Client
	exchanges []models.Exchange
}

// NewRecorder returns a Recorder bound to identity, scope-checked
// by s, with a default HTTP client that never uses an environment
// proxy (lab traffic must go direct).
func NewRecorder(identity models.Identity, s *scope.Scope) *Recorder {
	return NewRecorderWithClient(identity, s, &http.Client{
		Transport: &http.Transport{Proxy: nil},
	})
}

// NewRecorderWithClient is NewRecorder with an explicit HTTP client
// (tests inject a client backed by a local test server).
func NewRecorderWithClient(identity models.Identity, s *scope.Scope, client *http.Client) *Recorder {
	return &Recorder{identity: identity, scope: s, client: client}
}

// IdentityLabel is the label of the identity this recorder is bound to.
func (r *Recorder) IdentityLabel() string { return r.identity.Label }

// Request sends one request as this recorder's identity and records it.
//
// The scope check runs first: an out-of-scope URL returns an
// *OutOfScopeError before any traffic is sent and nothing is
// recorded. Per-request headers are merged over the session headers.
// Exactly one Exchange is appended to the recording and returned.
func (r *Recorder) Request(method, url string, headers map[string]string, body string) (models.Exchange, error) {
	if _, err := r.scope.Check(url); err != nil {
		return models.Exchange{}, err
	}
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, bodyReader)
	if err != nil {
		return models.Exchange{}, err
	}
	for name, value := range r.identity.AuthHeaders {
		req.Header.Set(name, value)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	for _, name := range sortedKeys(r.identity.Cookies) {
		req.AddCookie(&http.Cookie{Name: name, Value: r.identity.Cookies[name]})
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return models.Exchange{}, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return models.Exchange{}, err
	}
	exchange := models.Exchange{
		IdentityLabel: r.identity.Label,
		Method:        method,
		URL:           url,
		Status:        resp.StatusCode,
		RequestBody:   body,
		ResponseBody:  string(respBody),
	}
	r.exchanges = append(r.exchanges, exchange)
	return exchange, nil
}

// Exchanges returns a copy of this identity's recorded exchanges,
// in the order made.
func (r *Recorder) Exchanges() []models.Exchange {
	out := make([]models.Exchange, len(r.exchanges))
	copy(out, r.exchanges)
	return out
}

// Export writes the recording as HAR-like JSON.
//
// The file is a list of objects with only the Exchange fields. Auth
// material is never exported: headers and cookies stay out.
func (r *Recorder) Export(path string) error {
	return DumpExchanges(r.exchanges, path)
}

// Close releases idle connections held by the underlying HTTP client.
func (r *Recorder) Close() {
	r.client.CloseIdleConnections()
}

// exchangeRecord is the on-disk shape of one Exchange: exactly the
// exported fields, snake_case, in the Python field order.
type exchangeRecord struct {
	IdentityLabel string `json:"identity_label"`
	Method        string `json:"method"`
	URL           string `json:"url"`
	Status        int    `json:"status"`
	RequestBody   string `json:"request_body"`
	ResponseBody  string `json:"response_body"`
}

func toRecord(e models.Exchange) exchangeRecord {
	return exchangeRecord{
		IdentityLabel: e.IdentityLabel,
		Method:        e.Method,
		URL:           e.URL,
		Status:        e.Status,
		RequestBody:   e.RequestBody,
		ResponseBody:  e.ResponseBody,
	}
}

// DumpExchanges writes exchanges in the Recorder.Export format: a
// JSON list of objects with only the Exchange fields — no headers,
// no cookies, no auth material.
func DumpExchanges(exchanges []models.Exchange, path string) error {
	records := make([]exchangeRecord, 0, len(exchanges))
	for _, e := range exchanges {
		records = append(records, toRecord(e))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(records); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// LoadExchanges reads a file written by Recorder.Export back into
// Exchanges.
//
// Returns an error if the file is not a list of exchange objects
// with the exported fields.
func LoadExchanges(path string) ([]models.Exchange, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var items []map[string]any
	if err := dec.Decode(&items); err != nil {
		return nil, fmt.Errorf("%s does not contain an exchange list.", path)
	}
	if items == nil {
		return nil, fmt.Errorf("%s does not contain an exchange list.", path)
	}
	exchanges := make([]models.Exchange, 0, len(items))
	for i, item := range items {
		e, ok := recordToExchange(item)
		if !ok {
			return nil, fmt.Errorf("%s[%d] is not an exported exchange.", path, i)
		}
		exchanges = append(exchanges, e)
	}
	return exchanges, nil
}

// recordToExchange converts one decoded export record to an
// Exchange, reporting false when a field is missing or mistyped.
func recordToExchange(item map[string]any) (models.Exchange, bool) {
	for _, field := range exchangeFields {
		if _, ok := item[field]; !ok {
			return models.Exchange{}, false
		}
	}
	label, ok := item["identity_label"].(string)
	if !ok {
		return models.Exchange{}, false
	}
	method, ok := item["method"].(string)
	if !ok {
		return models.Exchange{}, false
	}
	url, ok := item["url"].(string)
	if !ok {
		return models.Exchange{}, false
	}
	status, ok := numberToInt(item["status"])
	if !ok {
		return models.Exchange{}, false
	}
	reqBody, ok := item["request_body"].(string)
	if !ok {
		return models.Exchange{}, false
	}
	respBody, ok := item["response_body"].(string)
	if !ok {
		return models.Exchange{}, false
	}
	return models.Exchange{
		IdentityLabel: label,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   reqBody,
		ResponseBody:  respBody,
	}, true
}

// numberToInt converts a JSON number (decoded with UseNumber) to an
// int, reporting false for non-numbers and non-integers.
func numberToInt(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.Atoi(n.String())
	if err != nil {
		return 0, false
	}
	return i, true
}

// LoadHar reads a HAR 1.2 capture (Chrome DevTools, Burp,
// mitmproxy, …) into Exchange values labelled identityLabel.
//
// HAR has no identity concept: the caller asserts which identity
// produced the capture — in practice one browser profile per test
// account, exported separately per account. Only the fields the
// Exchange model carries are imported (method, URL, status,
// request/response bodies); the capture's headers and cookies —
// where its auth material lives — are dropped by construction,
// exactly as Recorder.Export drops them.
//
// Entries that lack a request method/URL or a response status
// (websocket handshakes, malformed rows) are skipped. A response
// body declared base64 in the HAR content encoding is decoded.
// Returns an error when the file is not a HAR document with a
// log.entries list, or when a base64 body cannot be decoded.
func LoadHar(path, identityLabel string) ([]models.Exchange, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var data any
	if err := dec.Decode(&data); err != nil {
		return nil, err
	}
	doc, ok := data.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a HAR file (no log.entries list).", path)
	}
	log, ok := doc["log"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a HAR file (no log.entries list).", path)
	}
	entries, ok := log["entries"].([]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a HAR file (no log.entries list).", path)
	}
	exchanges := make([]models.Exchange, 0, len(entries))
	for _, entry := range entries {
		entryMap, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		exchange, ok, err := harEntryToExchange(entryMap, identityLabel, path)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		exchanges = append(exchanges, exchange)
	}
	return exchanges, nil
}

// harEntryToExchange converts one HAR entry to an Exchange.
// The second return value is false for entries to skip (missing
// method, URL or integer status); err is non-nil only for an
// undecodable base64 response body.
func harEntryToExchange(entry map[string]any, identityLabel, path string) (models.Exchange, bool, error) {
	request, ok := entry["request"].(map[string]any)
	if !ok {
		return models.Exchange{}, false, nil
	}
	response, ok := entry["response"].(map[string]any)
	if !ok {
		return models.Exchange{}, false, nil
	}
	method, _ := request["method"].(string)
	url, _ := request["url"].(string)
	status, ok := numberToInt(response["status"])
	if method == "" || url == "" || !ok {
		return models.Exchange{}, false, nil
	}
	requestBody := ""
	if postData, ok := request["postData"].(map[string]any); ok {
		if text, ok := postData["text"].(string); ok {
			requestBody = text
		}
	}
	responseBody := ""
	if content, ok := response["content"].(map[string]any); ok {
		if text, ok := content["text"].(string); ok {
			if encoding, _ := content["encoding"].(string); encoding == "base64" {
				decoded, err := base64.StdEncoding.DecodeString(text)
				if err != nil {
					return models.Exchange{}, false, fmt.Errorf(
						"%s: undecodable base64 response body for %s %s.", path, method, url)
				}
				responseBody = string(decoded)
			} else {
				responseBody = text
			}
		}
	}
	return models.Exchange{
		IdentityLabel: identityLabel,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   requestBody,
		ResponseBody:  responseBody,
	}, true, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
