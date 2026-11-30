package envelope

import (
	"errors"
	"reflect"
	"testing"
)

// maxSharedSliceDepth bounds how deep the walk descends into a shared slice
// record before the budget check fails. A shared slice is charged its
// remembered size on a repeat visit, so the walk stops 7 levels down here; with
// the memo lost for slices it walks the whole record, 20 levels.
const maxSharedSliceDepth = 12

// Slice walks allocate nothing, so allocations cannot show a lost slice memo.
// Each level the walk descends adds one wrapped error, which counts the work
// without a clock.
func TestSharedSlicesAreNotWalkedAgain(t *testing.T) {
	t.Parallel()
	checks := dataChecks{seen: make(map[dataVisit]int), remaining: maxRecordBytes}
	err := checks.valueErr(reflect.ValueOf(sharedSlices(18)), 2)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	depth := 0
	for e := err; e != nil; e = errors.Unwrap(e) {
		depth++
	}
	if depth > maxSharedSliceDepth {
		t.Errorf("walk descended %d levels into shared slices, want at most %d",
			depth, maxSharedSliceDepth)
	}
}

func sharedSlices(levels int) any {
	var node any = "leaf"
	for range levels {
		node = []any{node, node}
	}
	return node
}
