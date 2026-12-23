package verdictbench

import (
	"encoding/base64"
	"fmt"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/similarity"
)

// Corpus returns the built-in benchmark corpus:
// synthetic cases plus recorded-shape cases modelled on
// the 2026-12-16 live-proof shapes (crAPI vehicle
// location private value, Juice Shop 400 refusal, crAPI
// order served unauthenticated) with synthetic values —
// no recorded traffic, no real account data, and no
// live-lab claim. Markers are fixed well-formed canary
// strings so every run is byte-identical; a fresh
// registry is built per call.
//
// Ground truth is "reportable exploitable-private BOLA".
// The corpus deliberately includes shapes each tool is
// expected to miss: the baseline false-positives on
// identical public bodies and misses leaks wrapped in
// error/small bodies; the oracle misses vulnerable cases
// where no proof token was planted/extracted (a
// base64-encoded marker now confirms, wave 14C), and
// stays indeterminate on
// reflected/field-stripped/cache/public-access shapes.
func Corpus() []Case {
	marker := func(n int) string {
		return fmt.Sprintf("b0la-canary-%032x", n)
	}
	aliceEmail := "alice.private@example.test"
	bobEmail := "bob.private@example.test"

	// build assembles one case so the similarity pair and
	// the oracle input always describe the same cross
	// response. mutate adjusts the oracle proof context.
	build := func(id, shape string, vulnerable bool,
		owner, cross similarity.Response,
		mutate func(*oracle.Input)) Case {
		in := oracle.Input{
			OwnerLabel:  "alice",
			AccessedAs:  "bob",
			OwnerStatus: owner.Status,
			Replay: replay.Result{
				OwnerLabel: "alice",
				AccessedAs: "bob",
				Exchange: models.Exchange{
					IdentityLabel: "bob",
					Method:        "GET",
					URL:           "http://127.0.0.1/lab/" + id,
					Status:        cross.Status,
					ResponseBody:  cross.Body,
				},
			},
		}
		if mutate != nil {
			mutate(&in)
		}
		return Case{
			ID: id, Shape: shape, Vulnerable: vulnerable,
			Owner: owner, Cross: cross, Oracle: in,
		}
	}
	withMarker := func(n int) func(*oracle.Input) {
		return func(in *oracle.Input) {
			reg := canary.NewRegistry()
			// Fixed well-formed marker; Register cannot fail.
			_ = reg.Register(canary.Canary{Marker: marker(n), OwnerLabel: "alice"})
			in.Registry = reg
		}
	}
	withEmail := func(in *oracle.Input) {
		in.PrivateValues = []oracle.PrivateValue{{Field: "email", Value: aliceEmail}}
	}
	compose := func(fns ...func(*oracle.Input)) func(*oracle.Input) {
		return func(in *oracle.Input) {
			for _, fn := range fns {
				fn(in)
			}
		}
	}
	resp := func(status int, body string) similarity.Response {
		return similarity.Response{Status: status, Body: body}
	}

	var cases []Case

	// --- Ground-truth vulnerable (reportable BOLA) ---

	note := fmt.Sprintf(`{"id":"note-1001","title":"alice private note","body":"secret plans %s","owner":"alice"}`, marker(1))
	cases = append(cases, build("vuln-read-canary", "vulnerable read", true,
		resp(200, note), resp(200, note), withMarker(1)))

	vehicle := fmt.Sprintf(`{"vehicleId":"veh-77","latitude":33.7294,"longitude":73.0931,"email":%q}`, aliceEmail)
	cases = append(cases, build("vuln-read-private-value", "vulnerable read (crAPI vehicle shape)", true,
		resp(200, vehicle), resp(200, vehicle),
		compose(withEmail, func(in *oracle.Input) {
			in.UnauthenticatedBody = `{"error":"unauthorized"}`
		})))

	dynamicOwner := fmt.Sprintf(`{"id":"veh-77","note":"%s","timestamp":"2026-12-16T10:00:00Z","csrf_token":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`, marker(3))
	dynamicCross := fmt.Sprintf(`{"id":"veh-77","note":"%s","timestamp":"2026-12-16T10:05:31Z","csrf_token":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`, marker(3))
	cases = append(cases, build("vuln-dynamic-noise", "vulnerable read, rotating fields", true,
		resp(200, dynamicOwner), resp(200, dynamicCross), withMarker(3)))

	created := fmt.Sprintf(`{"id":"addr-7","street":"alice street %s","city":"Muzaffarabad"}`, marker(4))
	cases = append(cases, build("vuln-created-status", "vulnerable read, owner 201 cross 200", true,
		resp(201, created), resp(200, created), withMarker(4)))

	ownerList := fmt.Sprintf(`{"items":[{"id":"note-1001","title":"alice private note","body":"%s"},{"id":"note-1002","title":"alice second note","body":"groceries"}]}`, marker(5))
	crossList := fmt.Sprintf(`{"items":[{"id":"note-2001","title":"bob first note","body":"hello"},{"id":"note-2002","title":"bob second note","body":"world"},{"id":"note-2003","title":"bob third note","body":"again"},{"id":"note-1001","title":"alice private note","body":"%s"},{"id":"note-2004","title":"bob fourth note","body":"later"}]}`, marker(5))
	cases = append(cases, build("vuln-list-leak", "vulnerable list leak", true,
		resp(200, ownerList), resp(200, crossList), withMarker(5)))

	errorLeak := fmt.Sprintf(`{"error":"forbidden","detail":"object note-1001 body %s is not yours"}`, marker(6))
	cases = append(cases, build("vuln-error-body-leak", "vulnerable leak in 403 body", true,
		resp(200, note), resp(403, errorLeak), withMarker(6)))

	dashboard := fmt.Sprintf(`{"user":"alice","email":%q,"balance":1200,"orders":[11,12,13],"vehicle":"veh-77","address":"alice street","phone":"0300-0000000"}`, aliceEmail)
	cases = append(cases, build("vuln-private-value-small", "vulnerable private value, small cross body", true,
		resp(200, dashboard), resp(200, fmt.Sprintf(`{"email":%q}`, aliceEmail)), withEmail))

	// No canary planted and no private value extracted:
	// the leak is real but the oracle has no proof token.
	cases = append(cases, build("vuln-no-proof-token", "vulnerable read, no proof token available", true,
		resp(200, dashboard), resp(200, dashboard), nil))

	encodedOwner := fmt.Sprintf(`{"id":"note-1009","body":"%s"}`, marker(9))
	encodedCross := fmt.Sprintf(`{"id":"note-1009","body":"%s"}`,
		base64.StdEncoding.EncodeToString([]byte(marker(9))))
	cases = append(cases, build("vuln-encoded-marker", "vulnerable read, marker returned base64-encoded", true,
		resp(200, encodedOwner), resp(200, encodedCross), withMarker(9)))

	// --- Not reportable BOLA ---

	cases = append(cases, build("defended-403", "defended", false,
		resp(200, note), resp(403, `{"error":"forbidden"}`), withMarker(1)))
	cases = append(cases, build("defended-404", "defended", false,
		resp(200, note), resp(404, `{"error":"not found"}`), withMarker(1)))

	address := fmt.Sprintf(`{"id":"addr-7","street":"alice street %s","city":"Muzaffarabad","zip":"13100"}`, marker(12))
	cases = append(cases, build("defended-400-juice-shape", "defended (Juice Shop refusal shape)", false,
		resp(200, address), resp(400, `{"error":"Malicious activity detected"}`), withMarker(12)))

	bobNote := fmt.Sprintf(`{"id":"note-2001","title":"bob private note","body":"bob secret plans %s","owner":"bob","email":%q}`, marker(113), bobEmail)
	aliceNote := fmt.Sprintf(`{"id":"note-1001","title":"alice private note","body":"alice secret plans %s","owner":"alice","email":%q}`, marker(13), aliceEmail)
	cases = append(cases, build("defended-own-data", "defended, cross receives own object", false,
		resp(200, aliceNote), resp(200, bobNote),
		compose(withMarker(13), withEmail)))

	cases = append(cases, build("defended-soft-error", "defended, 200 error body", false,
		resp(200, note), resp(200, `{"error":"not found"}`), withMarker(1)))

	cases = append(cases, build("defended-login-page", "defended, login page served", false,
		resp(200, note), resp(200, `<html><title>Login</title><form>please sign in</form></html>`),
		withMarker(1)))

	post := `{"id":"post-55","author":"carol","title":"community announcement","body":"the workshop opens on monday for everyone"}`
	cases = append(cases, build("public-identical-post", "public endpoint, identical bodies", false,
		resp(200, post), resp(200, post), nil))

	feedback := `{"id":"fb-9","rating":5,"comment":"great shop, fast delivery","author":"dave"}`
	cases = append(cases, build("public-identical-feedback", "public endpoint, identical bodies", false,
		resp(200, feedback), resp(200, feedback), nil))

	catalogueOwner := `{"products":[{"id":"prod-3","name":"apple juice","price":1.99}],"timestamp":"2026-12-16T10:00:00Z"}`
	catalogueCross := `{"products":[{"id":"prod-3","name":"apple juice","price":1.99}],"timestamp":"2026-12-16T10:07:44Z"}`
	cases = append(cases, build("public-catalogue-volatile", "public endpoint, rotating timestamp", false,
		resp(200, catalogueOwner), resp(200, catalogueCross), nil))

	cases = append(cases, build("public-empty-204", "public endpoint, empty bodies", false,
		resp(204, ""), resp(204, ""), nil))

	reflected := fmt.Sprintf(`{"query":"%s","results":[{"title":"alice private note","body":"secret plans %s"}]}`, marker(20), marker(20))
	cases = append(cases, build("reflected-marker", "reflected input", false,
		resp(200, reflected), resp(200, reflected),
		compose(withMarker(20), func(in *oracle.Input) {
			in.Replay.Exchange.URL = "http://127.0.0.1/lab/search?q=" + marker(20)
			in.NegativeControlBody = reflected
		})))

	reflectedEmail := fmt.Sprintf(`{"query":%q,"results":[{"email":%q,"name":"alice"}]}`, aliceEmail, aliceEmail)
	cases = append(cases, build("reflected-private-value", "reflected input", false,
		resp(200, reflectedEmail), resp(200, reflectedEmail),
		compose(withEmail, func(in *oracle.Input) {
			in.NegativeControlBody = reflectedEmail
		})))

	strippedOwner := fmt.Sprintf(`{"id":"obj-12345","name":"shared name","email":%q,"note":"%s"}`, aliceEmail, marker(22))
	strippedCross := `{"id":"obj-12345","name":"shared name"}`
	cases = append(cases, build("field-stripped", "field-stripped read", false,
		resp(200, strippedOwner), resp(200, strippedCross),
		compose(withMarker(22), withEmail, func(in *oracle.Input) {
			in.ObjectID = "obj-12345"
		})))

	cacheCase := build("cache-leak", "cache-leak shape", false,
		resp(200, note), resp(200, note), withMarker(1))
	fresh := cacheCase.Oracle
	fresh.Replay.Exchange.Status = 403
	fresh.Replay.Exchange.ResponseBody = `{"error":"forbidden"}`
	cacheCase.Fresh = &fresh
	cases = append(cases, cacheCase)

	order := fmt.Sprintf(`{"id":"order-31","email":%q,"phone":"0300-0000000","total":42}`, aliceEmail)
	cases = append(cases, build("public-access-order-shape", "public access / broken auth (crAPI order shape)", false,
		resp(200, order), resp(200, order),
		compose(withEmail, func(in *oracle.Input) {
			in.UnauthenticatedBody = order
		})))

	shared := fmt.Sprintf(`{"id":"doc-8","title":"team document","body":"shared plans %s"}`, marker(25))
	cases = append(cases, build("shared-baseline", "shared object in attacker baseline", false,
		resp(200, shared), resp(200, shared),
		compose(withMarker(25), func(in *oracle.Input) {
			in.BaselineBodies = []string{shared}
		})))

	cases = append(cases, build("server-error", "cross-identity 500", false,
		resp(200, note), resp(500, `{"error":"internal server error"}`), withMarker(1)))

	cases = append(cases, build("redirect-to-login", "cross-identity redirect", false,
		resp(200, note), resp(302, `<html>login required</html>`), withMarker(1)))

	// --- 2026-12-17 shapes (collection leak + shared feed) ---

	// Private value leaking through the collection
	// endpoint, no canary: alice's email sits inside bob's
	// list response among bob's own entries.
	collectionCross := fmt.Sprintf(`{"items":[{"id":"note-2001","email":%q},{"id":"note-2002","email":%q},{"id":"note-1001","email":%q}]}`,
		bobEmail, bobEmail, aliceEmail)
	cases = append(cases, build("vuln-collection-private-value", "vulnerable collection leak, private value", true,
		resp(200, dashboard), resp(200, collectionCross),
		compose(withEmail, func(in *oracle.Input) {
			in.UnauthenticatedBody = `{"error":"unauthorized"}`
			in.BaselineBodies = []string{fmt.Sprintf(`{"items":[{"id":"note-2001","email":%q}]}`, bobEmail)}
		})))

	// Shared feed post (live crAPI community shape,
	// 2026-12-16): alice's canary post is served to bob
	// identically — and bob legitimately receives the same
	// marker in his own feed baseline, so it is shared
	// access, not BOLA. Without the baseline this is the
	// exact false confirmation the analyst had to downgrade.
	feedPost := fmt.Sprintf(`{"id":"post-77","author":"alice","content":"hello community %s"}`, marker(28))
	feedBaseline := fmt.Sprintf(`{"posts":[{"id":"post-76","content":"bob post"},{"id":"post-77","author":"alice","content":"hello community %s"}]}`, marker(28))
	cases = append(cases, build("shared-feed-post", "shared feed post in attacker baseline (crAPI community shape)", false,
		resp(200, feedPost), resp(200, feedPost),
		compose(withMarker(28), func(in *oracle.Input) {
			in.BaselineBodies = []string{feedBaseline}
			in.UnauthenticatedBody = `{"error":"unauthorized"}`
		})))

	// Defended collection: bob's list contains only his
	// own entries; alice's marker never appears.
	cases = append(cases, build("defended-own-list", "defended, cross list holds only own objects", false,
		resp(200, ownerList),
		resp(200, fmt.Sprintf(`{"items":[{"id":"note-2001","title":"bob first note","body":"hello %s"}]}`, marker(129))),
		withMarker(5)))

	return cases
}
