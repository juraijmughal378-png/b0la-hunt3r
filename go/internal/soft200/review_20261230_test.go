package soft200

import "testing"

// Review 2026-12-30 (lane B): declared-public spellings
// beside the ones already downgraded — privacyLevel /
// accessType / shareType fields, publicAccess /
// allowAnonymous / worldReadable / published truthy
// fields, state/status naming a public or published
// object, open/link/company/friends audiences, and
// permission/ACL grants to everyone — read as a
// manufactured bypass although public:true downgrades.
func TestReview20261230DeclaredPublicSpellingsDowngrade(t *testing.T) {
	canary := "canary-7f3a9b2c-private-marker"
	owner := Response{Status: 200, Body: `{"id":42,"note":"` + canary + `"}`}
	for name, body := range map[string]string{
		"privacyLevel public":    `{"note":"` + canary + `","privacyLevel":"public"}`,
		"privacy_level public":   `{"note":"` + canary + `","privacy_level":"public"}`,
		"accessType public":      `{"note":"` + canary + `","accessType":"public"}`,
		"shareType public":       `{"note":"` + canary + `","shareType":"public"}`,
		"visibility open":        `{"note":"` + canary + `","visibility":"open"}`,
		"visibility link":        `{"note":"` + canary + `","visibility":"link"}`,
		"visibility unlisted":    `{"note":"` + canary + `","visibility":"unlisted"}`,
		"visibility company":     `{"note":"` + canary + `","visibility":"company"}`,
		"visibility friends":     `{"note":"` + canary + `","visibility":"friends"}`,
		"visibility followers":   `{"note":"` + canary + `","visibility":"followers"}`,
		"visibility anyone link": `{"note":"` + canary + `","visibility":"anyone with the link"}`,
		"publicAccess":           `{"note":"` + canary + `","publicAccess":true}`,
		"allowPublicAccess":      `{"note":"` + canary + `","allowPublicAccess":true}`,
		"anonymousAccess":        `{"note":"` + canary + `","anonymousAccess":true}`,
		"allowAnonymous":         `{"note":"` + canary + `","allowAnonymous":true}`,
		"guestAccess":            `{"note":"` + canary + `","guestAccess":true}`,
		"worldReadable":          `{"note":"` + canary + `","worldReadable":true}`,
		"publiclyVisible":        `{"note":"` + canary + `","publiclyVisible":true}`,
		"isPubliclyAccessible":   `{"note":"` + canary + `","isPubliclyAccessible":true}`,
		"published":              `{"note":"` + canary + `","published":true}`,
		"isPublished":            `{"note":"` + canary + `","isPublished":true}`,
		"isSharedWithEveryone":   `{"note":"` + canary + `","is_shared_with_everyone":true}`,
		"state public":           `{"note":"` + canary + `","state":"public"}`,
		"status published":       `{"note":"` + canary + `","status":"published"}`,
		"permissions everyone":   `{"note":"` + canary + `","permissions":[{"principal":"everyone","action":"read"}]}`,
		"permissions star":       `{"note":"` + canary + `","permissions":[{"principal":"*","action":"read"}]}`,
		"acl AllUsers":           `{"note":"` + canary + `","acl":[{"grantee":"AllUsers","permission":"READ"}]}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Inconclusive || r.Rule != RuleCanaryDeclaredPublic {
			t.Errorf("%s: verdict %s (%s), want inconclusive declared-public",
				name, r.Verdict, r.Rule)
		}
	}
	// Controls: private/restricted declarations and
	// grants to a named principal stay proof.
	for name, body := range map[string]string{
		"privacyLevel private":  `{"note":"` + canary + `","privacyLevel":"private"}`,
		"accessType restricted": `{"note":"` + canary + `","accessType":"restricted"}`,
		"visibility owner":      `{"note":"` + canary + `","visibility":"owner"}`,
		"publicAccess false":    `{"note":"` + canary + `","publicAccess":false}`,
		"allowAnonymous false":  `{"note":"` + canary + `","allowAnonymous":false}`,
		"published false":       `{"note":"` + canary + `","published":false}`,
		"status draft":          `{"note":"` + canary + `","status":"draft"}`,
		"state active":          `{"note":"` + canary + `","state":"active"}`,
		"permissions owner":     `{"note":"` + canary + `","permissions":[{"principal":"owner","action":"read"}]}`,
		"acl named grantee":     `{"note":"` + canary + `","acl":[{"grantee":"user-123","permission":"READ"}]}`,
	} {
		r := JudgeEnforcement(Input{Owner: owner,
			Cross: Response{Status: 200, Body: body}, Canary: canary})
		if r.Verdict != Bypassed {
			t.Errorf("%s: verdict %s (%s), want bypassed", name, r.Verdict, r.Rule)
		}
	}
}
