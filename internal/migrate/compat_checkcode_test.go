package migrate

import (
	"context"
	"errors"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/schemacompat"
)

// CheckCode is called on every new database connection, with the numbers of the embedded migrations taken once (C3-R3-6). The memo must not
// change an answer: the same floor gives the same verdict on the first call and on every later one, and a read error is the caller's.
// Mutation: caching the verdict of the first call instead of the two numbers makes the second row of a pair wrong.
func TestCheckCodeAnswersTheSameOnEveryCall(t *testing.T) {
	reader := func(min int64, present bool, err error) MinCodeReader {
		return func(context.Context) (int64, bool, error) { return min, present, err }
	}
	for i := 0; i < 3; i++ {
		var tooOld *schemacompat.TooOldError
		if err := CheckCode(context.Background(), reader(Code()+1, true, nil)); !errors.As(err, &tooOld) || tooOld.Code != Code() {
			t.Fatalf("call %d: a floor above the code: %v", i, err)
		}
		if err := CheckCode(context.Background(), reader(1, true, nil)); err != nil {
			t.Fatalf("call %d: a floor below the code: %v", i, err)
		}
		if err := CheckCode(context.Background(), reader(0, false, nil)); !errors.Is(err, schemacompat.ErrNoFloor) {
			t.Fatalf("call %d: no floor on a build that has the table: %v", i, err)
		}
		boom := errors.New("boom")
		if err := CheckCode(context.Background(), reader(0, false, boom)); !errors.Is(err, boom) {
			t.Fatalf("call %d: a read error: %v", i, err)
		}
	}
}
