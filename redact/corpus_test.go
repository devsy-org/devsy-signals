package redact

// seededOffsets is a 32-bit linear congruential generator so a port in another
// language picks the same offsets.
func seededOffsets(size, count int) []int {
	modulus := uint(size + 1)
	state := uint32(1)
	offsets := make([]int, 0, count)
	for range count {
		state = state*1664525 + 1013904223
		offsets = append(offsets, int(uint(state)%modulus))
	}
	return offsets
}
