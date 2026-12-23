package planlint

import "testing"

// Wave 18A (2026-12-22): nested-swap target binding.
// stateverify refuses an unbound write/restore before
// traffic (same object, one parent-id swap, or the
// object id delimited in the body); planlint must catch
// the same shapes offline instead of blessing a plan
// that can only fail mid-run — or, read as a draft,
// points a destructive leg at a non-canary object.

func nestedWrite() Check {
	c := validWrite()
	c.ReadURL = "https://lab.example/api/users/7/notes/42"
	c.WriteURL = "https://lab.example/api/users/9/notes/42" // parent swap
	c.RestoreURL = "https://lab.example/api/users/7/notes/42"
	return c
}

func TestLintWave18ANestedSwapBinds(t *testing.T) {
	// Valid parent swap: child id identical, exactly one
	// earlier id differs, restore addresses the owner URL.
	lintClean(t, nestedWrite())

	// Deeper nest, one earlier id differs.
	c := nestedWrite()
	c.ReadURL = "https://lab.example/api/orgs/1/users/7/notes/42"
	c.WriteURL = "https://lab.example/api/orgs/1/users/9/notes/42"
	c.RestoreURL = c.ReadURL
	lintClean(t, c)

	// Same object and custom-action child stay clean.
	c = validWrite()
	c.WriteURL = "https://lab.example/api/notes/1/share"
	lintClean(t, c)
	c = validWrite()
	c.ReadURL = "https://lab.example/api/notes/note-1"
	c.WriteURL = "https://lab.example/api/notes/note-1/share"
	c.RestoreURL = c.ReadURL
	lintClean(t, c)

	// Identical query carrier on both legs binds.
	c = validWrite()
	c.ReadURL = "https://lab.example/api/notes?id=1"
	c.WriteURL = c.ReadURL
	c.RestoreURL = c.ReadURL
	lintClean(t, c)

	// GraphQL body-addressed write: delimited id token.
	c = validWrite()
	c.ReadURL = "https://lab.example/api/notes/g1"
	c.WriteMethod = "POST"
	c.WriteURL = "https://lab.example/graphql"
	c.WriteBody = `{"query":"mutation { update(id: \"g1\") }"}`
	c.RestoreMethod = "POST"
	c.RestoreURL = "https://lab.example/graphql"
	c.RestoreBody = `{"query":"mutation { update(id: \"g1\", body: \"{{marker}}\") }"}`
	lintClean(t, c)
}

func TestLintWave18AUnboundWriteRefused(t *testing.T) {
	for name, write := range map[string]string{
		"child differs":      "https://lab.example/api/users/9/notes/43",
		"two parents differ": "https://lab.example/api/orgs/2/users/9/notes/42",
		"resource differs":   "https://lab.example/api/users/9/items/42",
		"collection differs": "https://lab.example/api/groups/9/notes/42",
		"host differs":       "https://other.example/api/users/9/notes/42",
		"scheme differs":     "http://lab.example/api/users/9/notes/42",
		"swap plus action":   "https://lab.example/api/users/9/notes/42/share",
		"swap with query":    "https://lab.example/api/users/9/notes/42?id=43",
		"encoded separator":  "https://lab.example/api/users%2F9/notes/42",
		"traversal":          "https://lab.example/api/users/9/../users/9/notes/42",
		"parent collection":  "https://lab.example/api/users/7/notes",
		"unrelated object":   "https://lab.example/api/notes/99",
	} {
		c := nestedWrite()
		if name == "two parents differ" {
			c.ReadURL = "https://lab.example/api/orgs/1/users/7/notes/42"
			c.RestoreURL = c.ReadURL
		}
		c.WriteURL = write
		lintHas(t, c, SeverityError, "write_url does not address")
	}

	// Item write under a collection read is unbound: the
	// marker in a collection body proves no single item.
	c := validWrite()
	c.ReadURL = "https://lab.example/api/notes"
	lintHas(t, c, SeverityError, "write_url does not address")

	// Query-carried id mismatch is a different object.
	c = validWrite()
	c.ReadURL = "https://lab.example/api/notes?id=1"
	c.WriteURL = "https://lab.example/api/notes?id=2"
	c.RestoreURL = c.ReadURL
	lintHas(t, c, SeverityError, "write_url does not address")

	// Body id that is only a substring of a longer id
	// binds nothing.
	c = validWrite()
	c.ReadURL = "https://lab.example/api/notes/g1"
	c.WriteMethod = "POST"
	c.WriteURL = "https://lab.example/graphql"
	c.WriteBody = `{"query":"mutation { update(id: \"g12\") }"}`
	c.RestoreURL = c.ReadURL
	lintHas(t, c, SeverityError, "write_url does not address")
}

func TestLintWave18ARestoreNeverSwaps(t *testing.T) {
	// Restore to the swapped (peer-parent) URL: restore
	// must address the owner object itself.
	c := nestedWrite()
	c.RestoreURL = c.WriteURL
	lintHas(t, c, SeverityError, "restore_url does not address")

	// Restore to a different child / host likewise.
	for _, restore := range []string{
		"https://lab.example/api/users/7/notes/43",
		"https://other.example/api/users/7/notes/42",
		"https://lab.example/api/users/7/notes",
	} {
		c = nestedWrite()
		c.RestoreURL = restore
		lintHas(t, c, SeverityError, "restore_url does not address")
	}
}

func TestLintWave18AGraphQLBodyIDSwap(t *testing.T) {
	// Endpoint read/write: the object lives in the body
	// variables. A write naming a different id than the
	// snapshot read is an unbound destructive leg even
	// though the URLs match.
	c := validWrite()
	c.ReadURL = "https://lab.example/graphql"
	c.ReadMethod = "POST"
	c.ReadBody = `{"query":"query($id: ID!) { node(id: $id) { id body } }","variables":{"id":"RG9jdW1lbnQ6MQ=="}}`
	c.WriteMethod = "POST"
	c.WriteURL = "https://lab.example/graphql"
	c.WriteBody = `{"query":"mutation($input: In!) { update(input: $input) { id } }","variables":{"input":{"id":"RG9jdW1lbnQ6Mg==","body":"pwned"}}}`
	c.RestoreMethod = "POST"
	c.RestoreURL = "https://lab.example/graphql"
	c.RestoreBody = `{"query":"mutation($input: In!) { update(input: $input) { id } }","variables":{"input":{"id":"RG9jdW1lbnQ6MQ==","body":"{{marker}}"}}}`
	lintHas(t, c, SeverityError, "write_body names a different object id")

	// Same id in read/write/restore bodies stays clean,
	// including a nested input id and an ownerId sibling.
	c.WriteBody = `{"query":"mutation($input: In!) { update(input: $input) { id } }","variables":{"input":{"id":"RG9jdW1lbnQ6MQ==","ownerId":"bob","body":"pwned"}}}`
	lintClean(t, c)

	// Restore body naming another id is refused too.
	c.RestoreBody = `{"query":"mutation($input: In!) { update(input: $input) { id } }","variables":{"input":{"id":"RG9jdW1lbnQ6Mg==","body":"{{marker}}"}}}`
	lintHas(t, c, SeverityError, "restore_body names a different object id")
}
