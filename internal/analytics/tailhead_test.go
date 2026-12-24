package analytics

import (
	"context"
	"strings"
	"testing"
)

// TailHead (8.3) is where a stream with no Last-Event-ID starts: the newest (ingest_seq, row_id) of the last 15 minutes. It is one
// statement under one analytics turn, through the one builder, with the tenant and the floors of every other read, and no filter.
func TestTailHeadIsTheNewestPositionOfTheWindow(t *testing.T) {
	conn := scripted(func(r recorded) [][]any {
		if strings.Contains(r.sql, "ORDER BY ingest_seq DESC") {
			return [][]any{{uint64(77), uint64(5)}}
		}
		return nil
	})
	s := scopeFor(t, tenA, conn, newDir())
	pos, err := s.TailHead(context.Background())
	if err != nil || pos != (StreamPos{IngestSeq: 77, RowID: 5}) {
		t.Fatalf("head %+v %v", pos, err)
	}
	checkStatements(t, "TailHead", conn, tenA, 1)
	// With no row in the window the head is the zero position, and the stream then sends every row that arrives.
	empty := scopeFor(t, tenA, &fakeConn{}, newDir())
	if pos, err := empty.TailHead(context.Background()); err != nil || pos != (StreamPos{}) {
		t.Fatalf("head of an empty window %+v %v", pos, err)
	}
}
