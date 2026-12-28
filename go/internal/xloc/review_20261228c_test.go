package xloc

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28c (third pass): a bare id nested under a
// session object is never an observation — it is the session
// credential — but that protection only looked at the
// immediate parent key. Wrapping it in an envelope object
// ({"session":{"data":{"id":…}}}) replaced the parent with
// "data", so the session id was collected, conflicted
// against a query id, and printed in Locations/Detail.
func TestReview20261228cSessionIDUnderWrapperNeverCollected(t *testing.T) {
	uuid1 := "11111111-1111-4111-8111-111111111111"
	uuid2 := "22222222-2222-4222-8222-222222222222"
	for _, body := range []string{
		`{"session":{"data":{"id":"` + uuid1 + `"}}}`,
		`{"auth":{"result":{"payload":{"id":"` + uuid1 + `"}}}}`,
		`{"credentials":{"data":[{"id":"` + uuid1 + `"}]}}`,
	} {
		found := FindConflicts([]models.Exchange{
			ex("POST", "http://h/api/x?id="+uuid2, body),
		})
		if len(found) != 0 {
			t.Errorf("body %s: session id under wrapper collected: %+v", body, found)
		}
		for _, c := range found {
			if strings.Contains(c.Detail(), uuid1) {
				t.Errorf("session id printed in Detail: %s", c.Detail())
			}
		}
	}
	// Positive controls: a wrapper id under no sensitive
	// ancestor is still the resource id, and a bare id
	// nested under a named resource inside a session
	// payload is that resource's id, not the session's.
	found := FindConflicts([]models.Exchange{
		ex("PUT", "http://h/api/orders/1043", `{"data":{"id":1044}}`),
	})
	if len(found) != 1 || found[0].Parameter != "order" {
		t.Errorf("plain wrapper id stopped conflicting: %+v", found)
	}
	found = FindConflicts([]models.Exchange{
		ex("POST", "http://h/api/x?user_id=1043",
			`{"session":{"user":{"id":1044}}}`),
	})
	if len(found) != 1 || found[0].Parameter != "user" {
		t.Errorf("named resource id inside session payload lost: %+v", found)
	}
}
