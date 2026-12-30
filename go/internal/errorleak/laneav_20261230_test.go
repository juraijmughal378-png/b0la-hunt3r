package errorleak

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AV wave7 (2026-12-30): internal-host disclosure in
// connection-string spellings the DSN/ADO patterns missed —
// ADO.NET tcp: prefix, Npgsql Host=, bracketed private IPv6
// in a DSN, amqps/ldap schemes, MySQL connect/access-denied
// naming a private address, and resolver failures naming an
// internal suffix — plus bare MSSQL/MySQL/Postgres error
// shapes (invalid column name, backticked unknown column,
// duplicate entry, foreign-key constraint, missing database).
func TestLaneAVConnectionStringAndSQLShapes(t *testing.T) {
	for _, tc := range []struct{ body, category string }{
		{"Server=tcp:10.0.0.5,1433;Database=app", CategoryInternalHost},
		{"Host=db.internal;Database=app;Username=app", CategoryInternalHost},
		{"postgres://app:fake@[fd00::5]/db", CategoryInternalHost},
		{"redis://[::1]:6379/0", CategoryInternalHost},
		{"amqps://app:fake@10.0.0.5/vh", CategoryInternalHost},
		{"ldap://10.0.0.5:389", CategoryInternalHost},
		{"Can't connect to MySQL server on '10.0.0.5' (111)", CategoryInternalHost},
		{"Access denied for user 'app'@'10.0.0.5' (using password: YES)", CategoryInternalHost},
		{`could not translate host name "db.internal" to address`, CategoryInternalHost},
		{"getaddrinfo EAI_AGAIN cache.internal", CategoryInternalHost},
		{"Invalid column name 'email'.", CategorySQLError},
		{"Unknown column `email` in 'field list'", CategorySQLError},
		{"Duplicate entry 'a@example.test' for key 'users.email'", CategorySQLError},
		{"Cannot add or update a child row: a foreign key constraint fails", CategorySQLError},
		{`FATAL: database "app" does not exist`, CategorySQLError},
		{"Unknown database 'app_prod'", CategorySQLError},
	} {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/report", 500, tc.body)}))
		if e.Verdict != VerdictLeak || e.Categories[tc.category] != 1 {
			t.Errorf("body %q: entry=%+v, want %s leak", tc.body, e, tc.category)
		}
	}
	// Positive control: the classic DSN spelling still flags.
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/report", 500, "postgres://app:fake@10.0.0.5/db"),
	}))
	if e.Categories[CategoryInternalHost] != 1 {
		t.Errorf("control: entry=%+v, want internal_host", e)
	}
	// Benign controls: the same shapes naming public hosts
	// or a documentation-range address stay generic.
	for _, body := range []string{
		"Server=tcp:203.0.113.10,1433;Database=app",
		"Host=db.example.com;Database=app",
		"postgres://app:fake@[2001:db8::5]/db",
		"amqps://app:fake@203.0.113.10/vh",
		"Can't connect to MySQL server on '203.0.113.10' (111)",
		`could not translate host name "db.example.com" to address`,
		"something went wrong, please retry",
	} {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/report", 500, body)}))
		if e.Verdict != VerdictGeneric || len(e.Categories) != 0 {
			t.Errorf("control body %q: entry=%+v, want generic", body, e)
		}
	}
}
