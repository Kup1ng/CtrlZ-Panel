package restore

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// Times that do not read stop the step instead of marking a wrong period or none. Mutation: an unreadable stop is taken as no stop and the hours go
// unmarked without a word.
func TestAnalyticsGapSQLRefusesATimeItCannotRead(t *testing.T) {
	good := catalog.Line{Kind: catalog.KindClickHouse, Time: "2026-12-01T03:00:00Z"}
	if _, err := analyticsGapSQL(good, ""); err == nil {
		t.Error("no time of the stop was accepted")
	}
	if _, err := analyticsGapSQL(catalog.Line{Kind: catalog.KindClickHouse}, "2026-12-01T12:00:00Z"); err == nil {
		t.Error("a set with no time was accepted")
	}
	if _, err := analyticsGapSQL(good, "2026-12-01T12:00:00Z'); DROP TABLE ctrlz.nodes; --"); err == nil {
		t.Error("text after the time reached the statement")
	}
}
