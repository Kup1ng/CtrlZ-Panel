package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The start check of p7-admin-ops 10.5 and 10.9 item 2: every connection a pool opens asks schema_compat for the floor of the code and
// lets the service's own check judge it. It runs in AfterConnect, on the connection that was just made, so it holds for the eight pools
// of the hub, the compiler's pool, a pool that opened lazily (its first connection is checked when the database comes back) and a
// contract migration that raises the floor under a running older service (its next new connection is refused).

// qSchemaCompat reads the one row. Every login role holds SELECT on the table (migration 0178) and none can write it.
const qSchemaCompat = `SELECT min_code FROM ctrlz.schema_compat`

// CodeRefusal is the start check failing: this code is below the floor of the schema, or the schema has a floor this code cannot find.
// Its text holds two numbers and the way out, nothing else, so sanitize lets it through (an operator has to read it) the way it lets a role
// refusal through.
type CodeRefusal struct {
	msg   string
	cause error
}

func (e *CodeRefusal) Error() string { return e.msg }

// Unwrap lets a caller ask for the check's own error (schemacompat.TooOldError, schemacompat.ErrNoFloor) with errors.As and errors.Is.
func (e *CodeRefusal) Unwrap() error { return e.cause }

// readMinCode reads the floor on c. present is false for a missing table (42P01) and for a table with no row: the caller's check decides
// what that means for the build it belongs to (schemacompat.Service). Any other failure is an error and refuses the connection.
func readMinCode(ctx context.Context, c *pgx.Conn) (minCode int64, present bool, err error) {
	var n int32
	err = c.QueryRow(ctx, qSchemaCompat).Scan(&n)
	switch {
	case err == nil:
		return int64(n), true, nil
	case errors.Is(err, pgx.ErrNoRows):
		return 0, false, nil
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "42P01" {
		return 0, false, nil
	}
	return 0, false, fmt.Errorf("schema_compat check failed: %w", sanitize(err))
}

// checkCode runs the configured check on a fresh connection. A nil check is no check: a test or a tool that does not belong to a release
// leaves it nil, and internal/app sets it for every role it opens.
func checkCode(ctx context.Context, c *pgx.Conn, check func(ctx context.Context, minCode int64, present bool) error) error {
	if check == nil {
		return nil
	}
	minCode, present, err := readMinCode(ctx, c)
	if err != nil {
		return err
	}
	if err := check(ctx, minCode, present); err != nil {
		return &CodeRefusal{msg: "refusing to run: " + err.Error(), cause: err}
	}
	return nil
}
