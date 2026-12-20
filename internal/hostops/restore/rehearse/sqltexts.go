package rehearse

import (
	"fmt"
	"strings"
)

// The statements that the checks send to the rehearsal database, kept as one list so that a database test (internal/hostops/restore/tenantdb) runs the very text
// the host sends against the real schema. A column or table that a statement names wrongly then fails in CI and not on the owner's first rehearsal (13.1, 9.13 item
// 18). They hold constants and numbers the code made, never a value from a record.

const (
	sqlMigration = "SELECT 'mig|' || coalesce(max(version_id), 0) FROM ctrlz.schema_migrations;\n"
	// The highest audit id and its hash, the head that check 5's replay starts from (the hash is empty when the table is).
	sqlAuditHead = "SELECT 'head|' || coalesce(max(id), 0) || '|' || coalesce((SELECT encode(entry_hash, 'hex') FROM ctrlz.audit_log ORDER BY id DESC LIMIT 1), '') FROM ctrlz.audit_log;\n"
	sqlReadLog   = "SELECT 'e|' || seq || '|' || coalesce(encode(prev_hash, 'hex'), '') || '|' || encode(entry_hash, 'hex') || '|' || encode(payload, 'hex') FROM ctrlz.config_log ORDER BY seq;\n" +
		"SELECT 's|' || seq || '|' || encode(entry_hash, 'hex') || '|' || store_ref FROM ctrlz.config_snapshot ORDER BY seq DESC LIMIT 1;\n" +
		"SELECT 'r|' || log_restart_wanted FROM ctrlz.restore_state WHERE singleton;\n"
)

func sqlAuditAbove(head int64) string {
	return fmt.Sprintf("SELECT id || '|' || encode(entry_hash, 'hex') FROM ctrlz.audit_log WHERE id > %d;\n", head)
}

func sqlAuditIDs(ids []string) string {
	return "SELECT id || '|' || encode(entry_hash, 'hex') FROM ctrlz.audit_log WHERE id IN (" + strings.Join(ids, ",") + ");\n"
}

func sqlBaseCounts() string {
	var sb strings.Builder
	for _, t := range baseTables() {
		fmt.Fprintf(&sb, "SELECT '%[1]s|' || count(*) FROM ctrlz.%[1]s;\n", t.table)
	}
	return sb.String()
}

func sqlSealedProbes() string {
	var sb strings.Builder
	for _, p := range sealedProbes() {
		sb.WriteString(p.sql())
	}
	return sb.String()
}

// Statements is every statement of checks 3, 4, 5, 6 and 9 that reads the rehearsal database, by name, for the test that runs them on the real schema. Check 8's
// statements are ChecksumSQL and EraseSQL, and check 6's key numbers are restore.KeyNumbersSQL.
func Statements() map[string]string {
	return map[string]string{
		"migration":    sqlMigration,
		"audit_head":   sqlAuditHead,
		"audit_above":  sqlAuditAbove(0),
		"audit_ids":    sqlAuditIDs([]string{"1", "2"}),
		"read_log":     sqlReadLog,
		"base_counts":  sqlBaseCounts(),
		"sealed_probe": sqlSealedProbes(),
	}
}
