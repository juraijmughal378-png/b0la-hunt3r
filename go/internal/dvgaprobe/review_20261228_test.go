package dvgaprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// Review 2026-12-28 wave V: plant verification must not
// trust a non-2xx read-back body. A 500 echoing the
// marker/id/public=false shape is not proof the paste
// is private owner content (edit/delete read-backs
// already require 2xx).
func TestReview20261228PlantReadBackStatus(t *testing.T) {
	contentRe := regexp.MustCompile(`content: "([^"]*)"`)
	for _, tc := range []struct {
		readCode int
		wantErr  bool
	}{
		{500, true},
		{403, true},
		{200, false}, // positive control
	} {
		marker := ""
		p := wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
			var env struct {
				Query string `json:"query"`
			}
			_ = json.NewDecoder(r.Body).Decode(&env)
			if strings.Contains(env.Query, "createPaste") {
				marker = contentRe.FindStringSubmatch(env.Query)[1]
				fmt.Fprintf(w, `{"data":{"createPaste":{"id":1,"content":%q,"public":false}}}`, marker)
				return
			}
			w.WriteHeader(tc.readCode)
			fmt.Fprintf(w, `{"data":{"paste":{"id":1,"content":%q,"public":false}}}`, marker)
		})
		_, err := p.plant(context.Background())
		if tc.wantErr && err == nil {
			t.Errorf("read-back %d: plant verified from a non-2xx body", tc.readCode)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("read-back %d (positive control): plant err = %v", tc.readCode, err)
		}
	}
}
