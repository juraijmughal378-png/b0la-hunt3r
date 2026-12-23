package dvgaprobe

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// FuzzGraphQLResponseParsing feeds hostile GraphQL
// response bodies to the paste parsers and the leak
// judge. Invariant: readLeaks may only confirm when an
// independent re-parse finds the planted marker bound
// to the planted id with public=false — a marker in an
// errors extension, another paste, or a public paste
// confirms nothing, and nothing may panic.
func FuzzGraphQLResponseParsing(f *testing.F) {
	const marker = "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef"
	f.Add(`{"data":{"paste":{"id":7,"title":"t","content":"`+marker+`","public":false}}}`, "paste", 7)
	f.Add(`{"data":{"pastes":[{"id":7,"content":"`+marker+`","public":false}]}}`, "pastes", 7)
	f.Add(`{"data":{"paste":null},"errors":[{"message":"`+marker+`"}]}`, "paste", 7)
	f.Add(`{"data":{"paste":{"id":8,"content":"`+marker+`","public":false}}}`, "paste", 7)
	f.Add(`{"data":{"paste":{"id":7,"content":"`+marker+`","public":true}}}`, "paste", 7)
	f.Add(`not json`, "paste", 0)
	f.Add(``, "", -1)
	f.Add(`{"data":{"paste":{"id":1e999,"content":123,"public":"no"}}}`, "paste", 1)
	f.Fuzz(func(t *testing.T, body, field string, id int) {
		if len(body) > 1<<16 || len(field) > 256 {
			t.Skip()
		}
		for _, name := range []string{field, "paste", "pastes", "createPaste", "editPaste", "deletePaste"} {
			obj, _, ok := parsePaste(body, name)
			if ok && obj != nil && name == "paste" {
				// A parsed object must round-trip through JSON.
				if _, err := json.Marshal(obj); err != nil {
					t.Fatalf("parsed paste does not marshal: %v", err)
				}
			}
		}
		_, _, _ = parsePasteList(body)
		_ = systematicStatus(id)

		p := &probe{}
		planted := plantedPaste{id: id, marker: marker}
		if !p.readLeaks(body, planted) {
			return
		}
		// Independent verification of the confirmation.
		var env struct {
			Data struct {
				Paste  *pasteObj  `json:"paste"`
				Pastes []pasteObj `json:"pastes"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			t.Fatalf("readLeaks confirmed on unparseable body: %v", err)
		}
		bound := func(o pasteObj) bool {
			return o.ID == id && !o.Public && strings.Contains(o.Content, marker)
		}
		if env.Data.Paste != nil && bound(*env.Data.Paste) {
			return
		}
		for _, o := range env.Data.Pastes {
			if bound(o) {
				return
			}
		}
		t.Fatalf("readLeaks confirmed without id-bound private marker: %q", body)
	})
}

// FuzzValidatePreflight feeds hostile operator config
// to the preflight checklist. Invariants: Ready only
// when every item passes and the endpoint/identity/
// marker facts independently hold; Missing is exactly
// the failing item IDs in checklist order.
func FuzzValidatePreflight(f *testing.F) {
	const marker = "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef"
	f.Add("http://127.0.0.1:5013/graphql", "owner", "attacker", marker, "", "tok-a", "tok-b")
	f.Add("http://localhost/graphql", "owner", "attacker", marker, "", "tok-a", "tok-b")
	f.Add("https://example.com/graphql", "owner", "attacker", marker, "", "tok-a", "tok-b")
	f.Add("https://example.com/graphql", "owner", "attacker", marker, "example.com", "tok-a", "tok-b")
	f.Add("http://user:"+"pass"+"@127.0.0.1/graphql?x=1#frag", "anonymous", "ANONYMOUS", "bad", "", "same", "same")
	f.Add("", "", "", "", "", "", "")
	f.Add("://nonsense", " owner ", "OWNER", marker, "127.0.0.1", "", "tok-b")
	f.Add("http://:5013/graphql", "owner", "attacker", marker, " ", "tok-a", "tok-b")
	f.Add("http://127.0.0.1:0/graphql?", "owner", "anonymous\u200c", marker, "", "Bearer tok", "bearer  tok")
	f.Fuzz(func(t *testing.T, endpoint, ownerLabel, asLabel, marker, allowHost, ownerTok, asTok string) {
		if len(endpoint) > 4096 || len(ownerLabel) > 512 || len(asLabel) > 512 ||
			len(marker) > 512 || len(allowHost) > 512 {
			t.Skip()
		}
		cfg := Config{
			Endpoint:   endpoint,
			Owner:      Identity{Label: ownerLabel, Headers: map[string]string{"Authorization": ownerTok}},
			As:         Identity{Label: asLabel, Headers: map[string]string{"Authorization": asTok}},
			Marker:     marker,
			AllowHosts: []string{allowHost},
			Preflight: Preflight{
				AuthorisedLab:           true,
				OperatorStartedLoopback: true,
				WritesInScope:           true,
				DisposableAccounts:      true,
				CleanupAccepted:         true,
			},
		}
		rep := ValidatePreflight(cfg)
		// Missing must be exactly the failing IDs, in order.
		var wantMissing []string
		for _, item := range rep.Items {
			if !item.OK {
				wantMissing = append(wantMissing, item.ID)
			}
		}
		if strings.Join(rep.Missing, ",") != strings.Join(wantMissing, ",") {
			t.Fatalf("Missing %v, want failing items %v", rep.Missing, wantMissing)
		}
		if rep.Ready != (len(wantMissing) == 0) {
			t.Fatalf("Ready=%v with %d failing items", rep.Ready, len(wantMissing))
		}
		_ = isLoopbackHost(allowHost)
		_ = headersEqual(cfg.Owner.Headers, cfg.As.Headers)
		_ = actorName(cfg.Owner)
		if !rep.Ready {
			return
		}
		// Ready must independently imply the safety facts.
		u, err := url.Parse(endpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") ||
			u.Hostname() == "" || u.User != nil || u.RawQuery != "" ||
			u.ForceQuery || u.Fragment != "" ||
			strings.ContainsAny(endpoint, "# \t\r\n") {
			t.Fatalf("Ready with malformed endpoint %q", endpoint)
		}
		if port := u.Port(); port != "" {
			n := 0
			for _, c := range port {
				n = n*10 + int(c-'0')
			}
			if n < 1 || n > 65535 {
				t.Fatalf("Ready with undialable port in %q", endpoint)
			}
		} else if strings.HasSuffix(u.Host, ":") {
			t.Fatalf("Ready with empty port in %q", endpoint)
		}
		if !isLoopbackHost(u.Hostname()) &&
			!(strings.TrimSpace(allowHost) != "" &&
				strings.EqualFold(strings.TrimSpace(allowHost), u.Hostname())) {
			t.Fatalf("Ready with non-loopback, non-allowlisted host %q", u.Hostname())
		}
		if !canary.Valid(marker) {
			t.Fatalf("Ready with invalid marker %q", marker)
		}
		if !distinctNamedIdentities(ownerLabel, asLabel) ||
			reservedAnonymousLabel(ownerLabel, asLabel) {
			t.Fatalf("Ready with bad labels %q/%q", ownerLabel, asLabel)
		}
		if normalizeHeaderValue(ownerTok) == normalizeHeaderValue(asTok) {
			t.Fatalf("Ready with identical auth material")
		}
	})
}

// FuzzClassifyLegs folds arbitrary leg verdicts (mapped
// from fuzz bytes, including out-of-vocabulary values
// via combinePair inputs) and checks the labelling
// contract: reportable only for anonymous-confirmed
// disclosure or cross-confirmed beside anon-refused,
// and only for a known path class (unknown bases fail
// closed to candidate for every leg shape); defended
// only when both refused; everything else is an
// unreportable candidate.
func FuzzClassifyLegs(f *testing.F) {
	f.Add(byte(0), byte(1), byte(0))
	f.Add(byte(1), byte(0), byte(1))
	f.Add(byte(2), byte(2), byte(2))
	f.Add(byte(0), byte(2), byte(0))
	f.Fuzz(func(t *testing.T, crossB, anonB, baseB byte) {
		verdicts := []oracle.Verdict{
			oracle.Confirmed, oracle.NotConfirmed, oracle.Inconclusive,
			oracle.Verdict(""), oracle.Verdict("BOGUS"),
		}
		bases := []oracle.Class{
			oracle.ClassObjectRead, oracle.ClassObjectWrite,
			oracle.ClassObjectDelete, oracle.Class(""),
			oracle.ClassFieldStripped, oracle.ClassFunctionLevel,
			ClassUnauthenticatedRead, oracle.Class("OBJECT_READ"),
		}
		cross := verdicts[int(crossB)%len(verdicts)]
		anon := verdicts[int(anonB)%len(verdicts)]
		base := bases[int(baseB)%len(bases)]

		verdict, class, classification, reportable := classifyLegs(cross, anon, base)
		res := combineLegs("paste(id) read", base, cross, "c", anon, "a")
		if res.Verdict != verdict || res.Class != class ||
			res.Classification != classification || res.Reportable != reportable {
			t.Fatalf("combineLegs disagrees with classifyLegs: %+v", res)
		}
		validBase := base == oracle.ClassObjectRead ||
			base == oracle.ClassObjectWrite ||
			base == oracle.ClassObjectDelete
		switch {
		case !validBase:
			if verdict != oracle.Inconclusive || reportable ||
				classification != ClassificationCandidate || class != "" {
				t.Fatalf("unknown base %q mislabelled: cross=%v anon=%v -> %v %v %q %v",
					base, cross, anon, verdict, classification, class, reportable)
			}
		case anon == oracle.Confirmed:
			if verdict != oracle.Confirmed || !reportable ||
				classification != ClassificationUnauthenticatedDisclosure {
				t.Fatalf("anon confirmed mislabelled: %v %v %v", verdict, classification, reportable)
			}
			if class == base && base != "" {
				t.Fatalf("unauthenticated disclosure kept BOLA class %q", class)
			}
		case cross == oracle.Confirmed && anon == oracle.NotConfirmed:
			if verdict != oracle.Confirmed || !reportable ||
				classification != ClassificationCrossAccountBOLA || class != base {
				t.Fatalf("cross BOLA mislabelled: %v %v %q %v", verdict, classification, class, reportable)
			}
		case cross == oracle.NotConfirmed && anon == oracle.NotConfirmed:
			if verdict != oracle.NotConfirmed || reportable ||
				classification != ClassificationDefended || class != "" {
				t.Fatalf("defended mislabelled: %v %v %q %v", verdict, classification, class, reportable)
			}
		default:
			if verdict != oracle.Inconclusive || reportable ||
				classification != ClassificationCandidate || class != "" {
				t.Fatalf("candidate mislabelled: cross=%v anon=%v -> %v %v %q %v",
					cross, anon, verdict, classification, class, reportable)
			}
		}
		// combinePair: confirmed only on two confirmations.
		pair, _ := combinePair([]oracle.Verdict{cross, anon}, []string{"x", "y"})
		if pair == oracle.Confirmed &&
			!(cross == oracle.Confirmed && anon == oracle.Confirmed) {
			t.Fatalf("combinePair confirmed on %v/%v", cross, anon)
		}
		if pair == oracle.NotConfirmed &&
			!(cross == oracle.NotConfirmed && anon == oracle.NotConfirmed) {
			t.Fatalf("combinePair not-confirmed on %v/%v", cross, anon)
		}
	})
}
