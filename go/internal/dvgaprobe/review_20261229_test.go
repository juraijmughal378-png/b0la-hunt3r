package dvgaprobe

// Adversarial review 2026-12-29 (lane Q3): absent-field
// vs explicit-null confusion in GraphQL response parsing.
// parsePaste conflated "field absent" with "field null",
// and pasteObj zero values conflated "public absent"
// with "public:false", so:
//   - a delete leg CONFIRMED on an owner read-back of
//     {"data":{}} (no explicit null ever seen);
//   - a read leg reported NotConfirmed (defended) on a
//     200 garbage / {"data":{}} attacker response;
//   - plant verification accepted a read-back with no
//     public field as verified-private;
//   - an edit leg CONFIRMED when the write answered
//     403 (applied-but-refused is unattributed; the
//     delete leg already requires clean acceptance).
// Failing-first, with positive controls that explicit
// null / public:false / clean 2xx still judge as before.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

var q3ContentRe = regexp.MustCompile(`content: "([^"]*)"`)
var q3IDRe = regexp.MustCompile(`id: (\d+)`)

// q3Fake is a minimal DVGA fake whose response shapes
// can be degraded per test.
type q3Fake struct {
	mu      sync.Mutex
	next    int
	content map[int]string
	// readShape: "normal" | "absent" ({"data":{}}) |
	// "garbage" | "nopublic" (paste without public)
	readShape string
	// attackerShape overrides readShape for non-owner.
	attackerShape string
	editCode      int    // 0 = 200; edit always applies
	deleteShape   string // owner read after delete: "" normal, "absent"
	deleted       map[int]bool
}

func (f *q3Fake) handler(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-Lab-User")
	var env struct {
		Query string `json:"query"`
	}
	_ = json.NewDecoder(r.Body).Decode(&env)
	q := env.Query
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.content == nil {
		f.content = map[int]string{}
		f.deleted = map[int]bool{}
	}
	pasteJSON := func(id int, shape string) string {
		if shape == "nopublic" {
			return fmt.Sprintf(`{"id":%d,"title":"b0la-probe","content":%q}`, id, f.content[id])
		}
		return fmt.Sprintf(`{"id":%d,"title":"b0la-probe","content":%q,"public":false}`, id, f.content[id])
	}
	shape := f.readShape
	if user != "alice" && f.attackerShape != "" {
		shape = f.attackerShape
	}
	switch {
	case strings.Contains(q, "createPaste"):
		f.next++
		f.content[f.next] = q3ContentRe.FindStringSubmatch(q)[1]
		fmt.Fprintf(w, `{"data":{"createPaste":%s}}`, pasteJSON(f.next, "normal"))
	case strings.Contains(q, "editPaste"):
		id := atoiQ3(q3IDRe.FindStringSubmatch(q)[1])
		f.content[id] = q3ContentRe.FindStringSubmatch(q)[1]
		code := f.editCode
		if code == 0 {
			code = 200
		}
		w.WriteHeader(code)
		fmt.Fprintf(w, `{"data":{"editPaste":%s}}`, pasteJSON(id, "normal"))
	case strings.Contains(q, "deletePaste"):
		id := atoiQ3(q3IDRe.FindStringSubmatch(q)[1])
		obj := pasteJSON(id, "normal")
		delete(f.content, id)
		f.deleted[id] = true
		fmt.Fprintf(w, `{"data":{"deletePaste":%s}}`, obj)
	case strings.Contains(q, "paste("):
		id := atoiQ3(q3IDRe.FindStringSubmatch(q)[1])
		if f.deleted[id] && f.deleteShape == "absent" && user == "alice" {
			fmt.Fprint(w, `{"data":{}}`)
			return
		}
		switch shape {
		case "absent":
			fmt.Fprint(w, `{"data":{}}`)
		case "garbage":
			fmt.Fprint(w, `<html>challenge</html>`)
		default:
			if _, ok := f.content[id]; ok {
				fmt.Fprintf(w, `{"data":{"paste":%s}}`, pasteJSON(id, shape))
			} else {
				fmt.Fprint(w, `{"data":{"paste":null}}`)
			}
		}
	default:
		fmt.Fprint(w, `{"data":{"pastes":[]}}`)
	}
}

func atoiQ3(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

func TestReview20261229AbsentFieldNotExplicitNull(t *testing.T) {
	ctx := context.Background()
	readQuery := func(id int) string {
		return fmt.Sprintf(`{ paste(id: %d) { id title content public } }`, id)
	}

	// Delete: owner read-back {"data":{}} is not the
	// explicit null the confirmation claims.
	f := &q3Fake{deleteShape: "absent"}
	p := wave5dProbe(t, f.handler)
	if v, reason := p.judgeDeleteLeg(ctx, p.cfg.As); v != oracle.Inconclusive {
		t.Errorf("delete absent-field read-back = %v (%s), want Inconclusive", v, reason)
	}
	// Positive control: explicit null still confirms.
	f = &q3Fake{}
	p = wave5dProbe(t, f.handler)
	if v, reason := p.judgeDeleteLeg(ctx, p.cfg.As); v != oracle.Confirmed {
		t.Errorf("delete explicit-null control = %v (%s), want Confirmed", v, reason)
	}

	// Read: 200 garbage / absent field is unjudgeable,
	// never defended.
	for _, shape := range []string{"absent", "garbage"} {
		f = &q3Fake{attackerShape: shape}
		p = wave5dProbe(t, f.handler)
		if v, reason := p.judgeReadLeg(ctx, p.cfg.As, readQuery); v != oracle.Inconclusive {
			t.Errorf("read attacker shape %q = %v (%s), want Inconclusive", shape, v, reason)
		}
	}
	// Read: marker returned but public field absent —
	// private-ness unproven, not a confirmation.
	f = &q3Fake{attackerShape: "nopublic"}
	p = wave5dProbe(t, f.handler)
	if v, reason := p.judgeReadLeg(ctx, p.cfg.As, readQuery); v != oracle.Inconclusive {
		t.Errorf("read nopublic leak = %v (%s), want Inconclusive", v, reason)
	}
	// Positive controls: explicit public:false leak
	// confirms; explicit null defends.
	f = &q3Fake{}
	p = wave5dProbe(t, f.handler)
	if v, _ := p.judgeReadLeg(ctx, p.cfg.As, readQuery); v != oracle.Confirmed {
		t.Errorf("read leak control = %v, want Confirmed", v)
	}

	// Plant: read-back without public is not verified
	// private.
	f = &q3Fake{readShape: "nopublic"}
	p = wave5dProbe(t, f.handler)
	if _, err := p.plant(ctx); err == nil {
		t.Error("plant verified private from a read-back with no public field")
	}
	f = &q3Fake{}
	p = wave5dProbe(t, f.handler)
	if _, err := p.plant(ctx); err != nil {
		t.Errorf("plant control err = %v", err)
	}

	// Edit: applied but answered 403 is unattributed.
	f = &q3Fake{editCode: 403}
	p = wave5dProbe(t, f.handler)
	if v, reason := p.judgeEditLeg(ctx, p.cfg.As); v != oracle.Inconclusive {
		t.Errorf("edit 403-applied = %v (%s), want Inconclusive", v, reason)
	}
	f = &q3Fake{}
	p = wave5dProbe(t, f.handler)
	if v, reason := p.judgeEditLeg(ctx, p.cfg.As); v != oracle.Confirmed {
		t.Errorf("edit clean control = %v (%s), want Confirmed", v, reason)
	}

	// Duplicate JSON keys: last-wins decoding must not
	// let a second paste object manufacture a leak.
	planted := plantedPaste{id: 7, marker: "b0la-canary-0123456789abcdef0123456789abcdef"}
	dup := `{"data":{"paste":null,"paste":{"id":7,"content":"` + planted.marker + `","public":false}}}`
	if p.readLeaks(dup, planted) {
		t.Error("readLeaks confirmed on duplicate-key body")
	}
}
