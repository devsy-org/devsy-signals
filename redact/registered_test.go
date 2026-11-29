package redact

import (
	"runtime"
	"strings"
	"testing"
)

const maskedMiddle = "x *** y"

func allocatedBytes(run func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

//nolint:paralleltest // measures process-wide allocations
func TestRedactRegisteredAllocatesInProportionToMatches(t *testing.T) {
	redactor := New(Options{Values: []string{"raw", "x\ty"}})
	large := strings.Repeat("z", 8<<20)
	var unchanged string
	if bytes := allocatedBytes(
		func() { unchanged = redactor.redactRegistered(large) },
	); bytes > 1<<20 {
		t.Fatalf("no-match input allocated %d bytes", bytes)
	}
	if unchanged != large {
		t.Fatal("no-match input changed")
	}
	tail := large + "raw x\ty"
	var masked string
	if bytes := allocatedBytes(
		func() { masked = redactor.redactRegistered(tail) },
	); bytes > 24<<20 {
		t.Fatalf("one-match input allocated %d bytes", bytes)
	}
	if want := large + "*** ***"; masked != want {
		t.Fatal("trailing matches were not masked")
	}
	blank := strings.Repeat("\n", 100_000) + "tail"
	if got := redactor.redactRegistered(blank); got != blank {
		t.Fatal("blank records changed")
	}
}

//nolint:paralleltest // measures process-wide allocations
func TestRedactRegisteredDenseInputsStayBounded(t *testing.T) {
	size := 4 << 20
	tests := []struct {
		name   string
		values []string
		input  string
		want   string
	}{
		{"single byte value", []string{"a"}, strings.Repeat("a", size), defaultMask},
		{"nested values", []string{"a", "aa", "aaa"}, strings.Repeat("a", size), defaultMask},
		{"backslash value", []string{"\\"}, strings.Repeat("\\", size), defaultMask},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			redactor := New(Options{Values: tt.values})
			var got string
			if bytes := allocatedBytes(
				func() { got = redactor.redactRegistered(tt.input) },
			); bytes > 1<<20 {
				t.Fatalf("allocated %d bytes", bytes)
			}
			if got != tt.want {
				t.Fatalf("dense input produced %d bytes", len(got))
			}
		})
	}
}

func TestRedactRegisteredLongSpanAbsorbsEarlierGroups(t *testing.T) {
	t.Parallel()
	got := New(Options{Values: []string{"b", "xxabcdexx", "d"}}).redactRegistered("1 xxabcdexx 2")
	if got != "1 *** 2" {
		t.Fatalf("got %q", got)
	}
	got = New(Options{Values: []string{"zzzzzz", "yy", "xx"}}).redactRegistered("xx zzzzzz yy")
	if got != "*** *** ***" {
		t.Fatalf("got %q", got)
	}
}

//nolint:paralleltest // measures process-wide allocations
func TestRedactRegisteredSparseMatchesAllocateInProportionToOutput(t *testing.T) {
	redactor := New(Options{Values: []string{"a"}})
	input := strings.Repeat("a ", 4<<20)
	want := strings.Repeat("*** ", 4<<20)
	var got string
	if bytes := allocatedBytes(func() { got = redactor.redactRegistered(input) }); bytes > 80<<20 {
		t.Fatalf("sparse input allocated %d bytes", bytes)
	}
	if got != want {
		t.Fatal("sparse matches were not masked")
	}
}

func BenchmarkRedactRegisteredLongUnmatchedValue(b *testing.B) {
	redactor := New(Options{Values: []string{"a", "b", strings.Repeat("z", 64<<10)}})
	input := strings.Repeat("a,b;", 128<<10)
	want := strings.Repeat("***,***;", 128<<10)
	if got := redactor.redactRegistered(input); got != want {
		b.Fatal("disjoint matches were not masked in order")
	}

	b.SetBytes(int64(len(input)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		redactor.redactRegistered(input)
	}
}
