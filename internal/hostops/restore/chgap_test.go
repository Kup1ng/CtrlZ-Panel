package restore

import (
	"strings"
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

// The marks belong to no node: a revoke deletes the marks of its node, and after a server theft every old node is revoked. Mutation: one mark for
// each node of ctrlz.nodes.
func TestAnalyticsGapMarksBelongToNoNode(t *testing.T) {
	sql, err := analyticsGapSQL(catalog.Line{Kind: catalog.KindClickHouse, Time: "2026-12-01T03:00:00Z"}, "2026-12-01T12:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sql, "ctrlz.nodes") || !strings.Contains(sql, "'"+restoreGapNode+"'::uuid") {
		t.Errorf("the marks are written under the ids of nodes: %s", sql)
	}
}
