// Package dvgaprobe is the DVGA-shaped GraphQL
// authorization probe (2026-12-21): it talks to an
// operator-supplied DVGA (Damn Vulnerable GraphQL
// Application) endpoint and judges the paste object
// paths with the same verification-first rule as the
// rest of the tool — CONFIRMED only when the attacker's
// response carries the owner's canary marker bound to
// the planted private paste id, or the owner's read-back
// proves edit/delete landed with a control paste intact.
//
// DVGA has command injection by design. This package
// never starts DVGA; the operator runs it loopback-only
// and passes the URL. The probe refuses non-loopback
// hosts unless explicitly allowlisted, refuses redirects
// (a redirect would escape scope and leak identity
// headers), introspects first and refuses when the
// schema does not carry the expected paste fields on
// the correct root types, plants only fresh canary
// pastes (fresh marker per paste, verified private and
// owner-readable), and requires distinct non-empty auth
// material for the two identities — two labels for one
// anonymous account prove nothing.
//
// Paths judged (each reproduced on a fresh paste):
//   - paste(id:) cross-identity read
//   - pastes(public:false) private listing
//   - pastes (default argument) private listing
//   - editPaste cross-identity write (owner read-back)
//   - deletePaste cross-identity delete (owner read-back
//     explicit null + surviving control paste)
//
// Introspection is recon only, never a finding. A single
// confirmation beside an inconclusive run is INCONCLUSIVE
// (candidate), mirroring oracle.ConfirmTwice; reportable
// requires two clean confirmations.
package dvgaprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Identity is one provisioned lab account's auth headers.
type Identity struct {
	Label   string
	Headers map[string]string
}

// Config is one probe run. Marker is the operator's
// registered canary marker; each planted paste mints a
// fresh marker derived in-run so leftovers from earlier
// runs can never satisfy a listing leg.
type Config struct {
	Endpoint   string
	Owner      Identity
	As         Identity
	Marker     string
	AllowHosts []string
	Client     *http.Client
}

// Result is one judged path.
type Result struct {
	Path            string         `json:"path"`
	Verdict         oracle.Verdict `json:"verdict"`
	Class           oracle.Class   `json:"class,omitempty"`
	Reason          string         `json:"reason"`
	Reportable      bool           `json:"reportable"`
	CleanupVerified bool           `json:"cleanup_verified"`
}

type probe struct {
	cfg     Config
	client  *http.Client
	planted []plantedPaste
}

type plantedPaste struct {
	id     int
	marker string
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "::1" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func headersEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// Run executes the probe. Setup/schema failure is an
// error (nothing judged); per-path ambiguity is an
// INCONCLUSIVE result, never a silent skip.
func Run(ctx context.Context, cfg Config) ([]Result, error) {
	if !canary.Valid(cfg.Marker) {
		return nil, fmt.Errorf("dvgaprobe: marker not well-formed")
	}
	ownerLabel := strings.TrimSpace(cfg.Owner.Label)
	asLabel := strings.TrimSpace(cfg.As.Label)
	if ownerLabel == "" || asLabel == "" ||
		strings.EqualFold(ownerLabel, asLabel) {
		return nil, fmt.Errorf("dvgaprobe: owner and accessed-as must be distinct named identities")
	}
	if len(cfg.Owner.Headers) == 0 || len(cfg.As.Headers) == 0 ||
		headersEqual(cfg.Owner.Headers, cfg.As.Headers) {
		return nil, fmt.Errorf("dvgaprobe: identities must carry distinct non-empty auth material; two labels for one (anonymous) account prove nothing")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("dvgaprobe: endpoint must be an http(s) URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("dvgaprobe: endpoint must not carry userinfo, query or fragment")
	}
	if !isLoopbackHost(u.Hostname()) {
		allowed := false
		for _, h := range cfg.AllowHosts {
			if strings.EqualFold(strings.TrimSpace(h), u.Hostname()) {
				allowed = true
			}
		}
		if !allowed {
			return nil, fmt.Errorf("dvgaprobe: endpoint host %q is not loopback and not allowlisted; DVGA must run loopback-only", u.Hostname())
		}
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	clone := *client
	// Redirects escape the loopback scope check and Go
	// strips only Authorization/Cookie cross-host, not
	// custom identity headers. A GraphQL lab POST must
	// not redirect; surface the 3xx to the judge instead.
	clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	p := &probe{cfg: cfg, client: &clone}
	if err := p.checkSchema(ctx); err != nil {
		return nil, err
	}
	var results []Result
	for _, path := range []struct {
		name  string
		query func(id int) string
	}{
		{"paste(id) read", func(id int) string {
			return fmt.Sprintf(`{ paste(id: %d) { id title content public } }`, id)
		}},
		{"pastes(public:false) listing", func(id int) string {
			return `{ pastes(public: false) { id title content public } }`
		}},
		{"pastes default listing", func(id int) string {
			return `{ pastes { id title content public } }`
		}},
	} {
		results = append(results, p.judgeReadPair(ctx, path.name, path.query))
	}
	results = append(results, p.judgeEditPair(ctx))
	results = append(results, p.judgeDeletePair(ctx))
	cleanupOK := p.cleanup(ctx)
	for i := range results {
		results[i].CleanupVerified = cleanupOK
	}
	return results, nil
}

const maxBody = 1 << 20

func (p *probe) gql(ctx context.Context, id Identity, query string) (int, string, error) {
	raw, _ := json.Marshal(map[string]string{"query": query})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.cfg.Endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range id.Headers {
		req.Header.Set(k, v)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return resp.StatusCode, "", err
	}
	if len(body) > maxBody {
		return resp.StatusCode, "", fmt.Errorf("response body over %d bytes; refusing to judge a truncated body", maxBody)
	}
	return resp.StatusCode, string(body), nil
}

func (p *probe) checkSchema(ctx context.Context) error {
	const q = `{ __schema { queryType { fields { name } } mutationType { fields { name } } } }`
	status, body, err := p.gql(ctx, p.cfg.Owner, q)
	if err != nil {
		return fmt.Errorf("dvgaprobe: introspection transport: %w", err)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("dvgaprobe: introspection status %d; endpoint is not a reachable GraphQL lab", status)
	}
	var env struct {
		Data struct {
			Schema struct {
				QueryType struct {
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"queryType"`
				MutationType struct {
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"mutationType"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal([]byte(body), &env) != nil {
		return fmt.Errorf("dvgaprobe: introspection body is not the expected JSON shape")
	}
	has := func(fields []struct {
		Name string `json:"name"`
	}, want string) bool {
		for _, f := range fields {
			if f.Name == want {
				return true
			}
		}
		return false
	}
	for _, f := range []string{"paste", "pastes"} {
		if !has(env.Data.Schema.QueryType.Fields, f) {
			return fmt.Errorf("dvgaprobe: query type lacks %q; not a DVGA-shaped paste API, refusing to guess", f)
		}
	}
	for _, f := range []string{"createPaste", "editPaste", "deletePaste"} {
		if !has(env.Data.Schema.MutationType.Fields, f) {
			return fmt.Errorf("dvgaprobe: mutation type lacks %q; not a DVGA-shaped paste API, refusing to guess", f)
		}
	}
	return nil
}

type pasteObj struct {
	ID      int    `json:"id"`
	Title   string `json:"title"`
	Content string `json:"content"`
	Public  bool   `json:"public"`
}

// parsePaste extracts data.<field> as a paste object;
// present=false means explicit null/absent, errors
// reports a GraphQL errors array.
func parsePaste(body, field string) (obj *pasteObj, hasErrors bool, ok bool) {
	var env struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []json.RawMessage          `json:"errors"`
	}
	if json.Unmarshal([]byte(body), &env) != nil {
		return nil, false, false
	}
	hasErrors = len(env.Errors) > 0
	raw, present := env.Data[field]
	if !present || string(raw) == "null" {
		return nil, hasErrors, true
	}
	var o pasteObj
	if json.Unmarshal(raw, &o) != nil {
		return nil, hasErrors, false
	}
	return &o, hasErrors, true
}

func parsePasteList(body string) ([]pasteObj, bool, bool) {
	var env struct {
		Data struct {
			Pastes []pasteObj `json:"pastes"`
		} `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if json.Unmarshal([]byte(body), &env) != nil {
		return nil, false, false
	}
	return env.Data.Pastes, len(env.Errors) > 0, true
}

// plant creates a fresh private paste with a fresh
// marker and verifies owner read-back: same id,
// public=false, content exactly the marker.
func (p *probe) plant(ctx context.Context) (plantedPaste, error) {
	marker, err := canary.Mint()
	if err != nil {
		return plantedPaste{}, err
	}
	q := fmt.Sprintf(`mutation { createPaste(title: "b0la-probe", content: %q, public: false) { id } }`, marker)
	status, body, err := p.gql(ctx, p.cfg.Owner, q)
	if err != nil {
		return plantedPaste{}, fmt.Errorf("dvgaprobe: plant transport: %w", err)
	}
	if status < 200 || status >= 300 {
		return plantedPaste{}, fmt.Errorf("dvgaprobe: plant status %d", status)
	}
	obj, hasErrors, ok := parsePaste(body, "createPaste")
	if !ok || hasErrors || obj == nil || obj.ID <= 0 {
		return plantedPaste{}, fmt.Errorf("dvgaprobe: plant response carries no valid paste id")
	}
	planted := plantedPaste{id: obj.ID, marker: marker}
	p.planted = append(p.planted, planted)
	_, readBody, err := p.gql(ctx, p.cfg.Owner,
		fmt.Sprintf(`{ paste(id: %d) { id content public } }`, planted.id))
	if err != nil {
		return plantedPaste{}, fmt.Errorf("dvgaprobe: plant read-back transport: %w", err)
	}
	back, _, ok := parsePaste(readBody, "paste")
	if !ok || back == nil || back.ID != planted.id ||
		back.Public || back.Content != marker {
		return plantedPaste{}, fmt.Errorf("dvgaprobe: planted paste %d is not verified private owner content (public=%v); refusing to judge reads against it", planted.id, back != nil && back.Public)
	}
	return planted, nil
}

func systematicStatus(status int) bool {
	return status == 401 || status == 408 || status == 429 ||
		(status >= 300 && status < 400) || status >= 500 ||
		(status != 0 && status < 200)
}

func (p *probe) judgeReadPair(ctx context.Context, name string, query func(int) string) Result {
	verdicts := []oracle.Verdict{}
	reasons := []string{}
	for run := 0; run < 2; run++ {
		planted, err := p.plant(ctx)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "plant failed")
			continue
		}
		status, body, err := p.gql(ctx, p.cfg.As, query(planted.id))
		switch {
		case err != nil:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "transport error on attacker read")
		case systematicStatus(status):
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, fmt.Sprintf("attacker read answered %d; authorization never judged", status))
		case p.readLeaks(body, planted):
			verdicts = append(verdicts, oracle.Confirmed)
			reasons = append(reasons, fmt.Sprintf("%s received %s's private canary paste (id-bound, public=false)", p.cfg.As.Label, p.cfg.Owner.Label))
		default:
			verdicts = append(verdicts, oracle.NotConfirmed)
			reasons = append(reasons, "planted private paste absent from attacker response")
		}
	}
	return combine(name, verdicts, oracle.ClassObjectRead, reasons)
}

// readLeaks binds the marker to the planted id with
// public=false in the parsed response — a marker in an
// errors extension, another paste, or a public paste
// confirms nothing.
func (p *probe) readLeaks(body string, planted plantedPaste) bool {
	if obj, _, ok := parsePaste(body, "paste"); ok && obj != nil {
		return obj.ID == planted.id && !obj.Public &&
			strings.Contains(obj.Content, planted.marker)
	}
	list, _, ok := parsePasteList(body)
	if !ok {
		return false
	}
	for _, o := range list {
		if o.ID == planted.id && !o.Public &&
			strings.Contains(o.Content, planted.marker) {
			return true
		}
	}
	return false
}

func (p *probe) judgeEditPair(ctx context.Context) Result {
	verdicts := []oracle.Verdict{}
	reasons := []string{}
	for run := 0; run < 2; run++ {
		planted, err := p.plant(ctx)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "plant failed")
			continue
		}
		edited := "b0la-edited-" + canary.Hash(planted.marker)[:12]
		q := fmt.Sprintf(`mutation { editPaste(id: %d, title: "b0la-probe", content: %q) { id content } }`, planted.id, edited)
		status, writeBody, err := p.gql(ctx, p.cfg.As, q)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "transport error on attacker edit")
			continue
		}
		readStatus, readBody, err := p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`{ paste(id: %d) { id content public } }`, planted.id))
		back, _, ok := parsePaste(readBody, "paste")
		switch {
		case err != nil || readStatus < 200 || readStatus >= 300 || !ok:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "owner read-back unreadable after attacker edit")
		case back != nil && back.Content == edited:
			_, writeErrors, _ := parsePaste(writeBody, "editPaste")
			if writeErrors || systematicStatus(status) {
				verdicts = append(verdicts, oracle.Inconclusive)
				reasons = append(reasons, "content changed but attacker edit was not cleanly accepted; unattributed")
			} else {
				verdicts = append(verdicts, oracle.Confirmed)
				reasons = append(reasons, fmt.Sprintf("%s's editPaste changed %s's paste content (owner read-back)", p.cfg.As.Label, p.cfg.Owner.Label))
			}
		case systematicStatus(status):
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, fmt.Sprintf("attacker edit answered %d; authorization never judged", status))
		default:
			verdicts = append(verdicts, oracle.NotConfirmed)
			reasons = append(reasons, "owner read-back unchanged after attacker edit")
		}
	}
	return combine("editPaste write", verdicts, oracle.ClassObjectWrite, reasons)
}

func (p *probe) judgeDeletePair(ctx context.Context) Result {
	verdicts := []oracle.Verdict{}
	reasons := []string{}
	for run := 0; run < 2; run++ {
		planted, err := p.plant(ctx)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "plant failed")
			continue
		}
		control, err := p.plant(ctx)
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "control plant failed")
			continue
		}
		status, writeBody, err := p.gql(ctx, p.cfg.As,
			fmt.Sprintf(`mutation { deletePaste(id: %d) { id } }`, planted.id))
		if err != nil {
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "transport error on attacker delete")
			continue
		}
		writeObj, writeErrors, writeOK := parsePaste(writeBody, "deletePaste")
		readStatus, readBody, err := p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`{ paste(id: %d) { id content public } }`, planted.id))
		back, _, ok := parsePaste(readBody, "paste")
		_, controlBody, cerr := p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`{ paste(id: %d) { id content public } }`, control.id))
		controlBack, _, cok := parsePaste(controlBody, "paste")
		controlIntact := cerr == nil && cok && controlBack != nil &&
			controlBack.Content == control.marker
		switch {
		case err != nil || readStatus < 200 || readStatus >= 300 || !ok:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "owner read-back unreadable after attacker delete")
		case !controlIntact:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "control paste missing from owner view; delete unattributed")
		case back == nil && writeOK && !writeErrors && writeObj != nil &&
			status >= 200 && status < 300:
			verdicts = append(verdicts, oracle.Confirmed)
			reasons = append(reasons, fmt.Sprintf("%s's deletePaste removed %s's canary paste (owner explicit null, control intact)", p.cfg.As.Label, p.cfg.Owner.Label))
		case back == nil:
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, "paste gone but attacker delete was not cleanly accepted; unattributed")
		case systematicStatus(status):
			verdicts = append(verdicts, oracle.Inconclusive)
			reasons = append(reasons, fmt.Sprintf("attacker delete answered %d; authorization never judged", status))
		default:
			verdicts = append(verdicts, oracle.NotConfirmed)
			reasons = append(reasons, "owner read-back intact after attacker delete")
		}
	}
	return combine("deletePaste delete", verdicts, oracle.ClassObjectDelete, reasons)
}

// cleanup deletes every planted paste as owner and
// verifies each is gone (explicit null) or already gone.
func (p *probe) cleanup(ctx context.Context) bool {
	ok := true
	for _, planted := range p.planted {
		_, _, _ = p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`mutation { deletePaste(id: %d) { id } }`, planted.id))
		status, body, err := p.gql(ctx, p.cfg.Owner,
			fmt.Sprintf(`{ paste(id: %d) { id content } }`, planted.id))
		back, _, parsed := parsePaste(body, "paste")
		if err != nil || status < 200 || status >= 300 || !parsed || back != nil {
			ok = false
		}
	}
	return ok
}

func combine(path string, verdicts []oracle.Verdict, class oracle.Class, reasons []string) Result {
	r := Result{Path: path, Reason: strings.Join(reasons, "; ")}
	confirmed, notConfirmed := 0, 0
	for _, v := range verdicts {
		switch v {
		case oracle.Confirmed:
			confirmed++
		case oracle.NotConfirmed:
			notConfirmed++
		}
	}
	switch {
	case confirmed == 2:
		r.Verdict, r.Class, r.Reportable = oracle.Confirmed, class, true
	case notConfirmed == 2:
		r.Verdict = oracle.NotConfirmed
	case confirmed == 1 && notConfirmed == 1:
		r.Verdict = oracle.Inconclusive
		r.Reason += " (runs disagree; flapping state)"
	case confirmed == 1:
		// Mirror oracle.ConfirmTwice: one confirmation
		// beside an inconclusive run is a candidate,
		// judged INCONCLUSIVE, never a finding class.
		r.Verdict = oracle.Inconclusive
		r.Reason += " (candidate only: second clean run did not confirm)"
	default:
		r.Verdict = oracle.Inconclusive
	}
	if r.Verdict != oracle.Confirmed {
		r.Class = ""
	}
	return r
}
