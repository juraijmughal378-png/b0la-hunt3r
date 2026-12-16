package mutation

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/globalid"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// User:42 / User:99 / Order:99, base64 std padded.
const (
	gidUser42  = "VXNlcjo0Mg=="
	gidUser99  = "VXNlcjo5OQ=="
	gidOrder99 = "T3JkZXI6OTk="
)

func gqlExchange(body string) models.Exchange {
	return models.Exchange{Method: "POST", URL: "https://lab.test/graphql", RequestBody: body}
}

func TestMutateGlobalIDLocalOwnerReencoded(t *testing.T) {
	// Owner given as local ID; the body carries it encoded
	// under a badly named variable. The swap must stay a
	// global ID naming the other object, not degrade to
	// a bare "99".
	body := `{"query":"query($cursor: ID!) { node(id: $cursor) { id } }","variables":{"cursor":"` + gidUser42 + `"}}`
	ms := Mutate(gqlExchange(body), "42", "99")
	if len(ms) != 1 || ms[0].Kind != KindGlobalID {
		t.Fatalf("got %+v", ms)
	}
	if !strings.Contains(ms[0].Body, `"`+gidUser99+`"`) || strings.Contains(ms[0].Body, `"99"`) {
		t.Fatalf("body not re-encoded: %s", ms[0].Body)
	}
	if strings.Contains(ms[0].Description, "42") || strings.Contains(ms[0].Description, "99") {
		t.Fatalf("description embeds an ID: %q", ms[0].Description)
	}
}

func TestMutateGlobalIDOwnerAndOtherEncoded(t *testing.T) {
	// Owner encoded raw/unpadded, body padded, other
	// encoded: replacement follows the body's spelling.
	body := `{"query":"query($id: ID!) { node(id: $id) { id } }","variables":{"id":"` + gidUser42 + `"}}`
	ms := Mutate(gqlExchange(body), "VXNlcjo0Mg", gidUser99)
	if len(ms) != 1 || ms[0].Kind != KindGlobalID ||
		!strings.Contains(ms[0].Body, `"`+gidUser99+`"`) {
		t.Fatalf("got %+v", ms)
	}
	// The plain textual swap must not also fire on the
	// same span (it would leave the raw other spelling
	// or a bare local ID behind).
	for _, m := range ms {
		if m.Kind == KindJSONBody {
			t.Fatalf("duplicate plain swap on global span: %+v", m)
		}
	}
}

func TestMutateGlobalIDPreservesAlphabetAndPadding(t *testing.T) {
	// Note:~ in raw URL alphabet; swap local ID.
	rawURL, ok := globalid.Encode("Note", "~", globalid.AlphabetURL, false)
	if !ok || !strings.Contains(rawURL, "-") {
		t.Fatalf("fixture: %q %v", rawURL, ok)
	}
	body := `{"variables":{"id":"` + rawURL + `"}}`
	ms := Mutate(gqlExchange(body), "~", "~~")
	if len(ms) != 1 || ms[0].Kind != KindGlobalID {
		t.Fatalf("got %+v", ms)
	}
	want, _ := globalid.Encode("Note", "~~", globalid.AlphabetURL, false)
	if !strings.Contains(ms[0].Body, `"`+want+`"`) || strings.ContainsAny(want, "+/=") {
		t.Fatalf("body=%s want value %q", ms[0].Body, want)
	}
}

func TestMutateGlobalIDTypeConfusionOptInOnly(t *testing.T) {
	body := `{"variables":{"id":"` + gidUser42 + `"}}`
	// Default: a different-type victim is never emitted.
	if ms := Mutate(gqlExchange(body), "42", gidOrder99); len(ms) != 0 {
		t.Fatalf("type confusion emitted by default: %+v", ms)
	}
	ms := MutateWithOptions(gqlExchange(body), "42", gidOrder99,
		Options{IncludeTypeConfusion: true})
	if len(ms) != 1 || ms[0].Kind != KindGlobalIDTypeConfusion ||
		!strings.Contains(ms[0].Body, `"`+gidOrder99+`"`) ||
		!strings.Contains(ms[0].Description, "never auto-confirm") {
		t.Fatalf("opt-in confusion: %+v", ms)
	}
}

func TestMutateGlobalIDNoMatchShapes(t *testing.T) {
	// Different local ID inside the encoding: no swap.
	body := `{"variables":{"id":"` + gidUser99 + `"}}`
	if ms := Mutate(gqlExchange(body), "42", "7"); len(ms) != 0 {
		t.Fatalf("wrong object swapped: %+v", ms)
	}
	// Global ID as a JSON key is never touched.
	body = `{"` + gidUser42 + `":"x"}`
	if ms := Mutate(gqlExchange(body), "42", "99"); len(ms) != 0 {
		t.Fatalf("key swapped: %+v", ms)
	}
	// Embedded in a larger string: not a whole value.
	body = `{"variables":{"id":"prefix-` + gidUser42 + `"}}`
	for _, m := range Mutate(gqlExchange(body), "42", "99") {
		if m.Kind == KindGlobalID {
			t.Fatalf("embedded value re-encoded: %+v", m)
		}
	}
	// Other ID that cannot be a local ID: no broken mint.
	body = `{"variables":{"id":"` + gidUser42 + `"}}`
	if ms := Mutate(gqlExchange(body), "42", "not a local id"); len(ms) != 0 {
		t.Fatalf("invalid local minted: %+v", ms)
	}
}

func TestMutateGlobalIDAlongsidePlainFields(t *testing.T) {
	// One global field and one plain field, one mutation
	// each, document order.
	body := `{"variables":{"id":"` + gidUser42 + `","ownerId":"42"}}`
	ms := Mutate(gqlExchange(body), "42", "99")
	if len(ms) != 2 || ms[0].Kind != KindGlobalID || ms[1].Kind != KindJSONBody {
		t.Fatalf("got %+v", ms)
	}
	if !strings.Contains(ms[1].Body, `"ownerId":"99"`) ||
		!strings.Contains(ms[1].Body, gidUser42) {
		t.Fatalf("plain mutation disturbed global field: %s", ms[1].Body)
	}
}
