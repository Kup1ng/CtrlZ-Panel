package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestLintIsWiredIntoGenmig proves the command refuses a tree the lint refuses, and says nothing while no migration creates
// schema_compat: that is how the published migrations stay as they are.
func TestLintIsWiredIntoGenmig(t *testing.T) {
	root := t.TempDir()
	pg, ch := filepath.Join(root, "pg"), filepath.Join(root, "ch")
	write(t, pg, "0001_a.sql", "-- +goose Up\nDROP TABLE x;\n")
	write(t, ch, "0009_x.sql", "-- +goose Up\nSELECT 1;\n")
	if err := lintMigrations(pg, ch); err != nil {
		t.Fatalf("dormant before schema_compat exists: %v", err)
	}
	write(t, pg, "0002_compat.sql", "-- +goose Up\nCREATE TABLE ctrlz.schema_compat (singleton boolean PRIMARY KEY, min_code integer NOT NULL);\n")
	write(t, pg, "0003_b.sql", "-- ctrlz:expand\nDROP TABLE x;\n")
	err := lintMigrations(pg, ch)
	if err == nil || !strings.Contains(err.Error(), "0003_b.sql:2") || !strings.Contains(err.Error(), "0009_x.sql") {
		t.Fatalf("the Postgres and the ClickHouse finding should both be named: %v", err)
	}
	if strings.Contains(err.Error(), "0001_a.sql") {
		t.Fatalf("a file below the floor is never read: %v", err)
	}
}
