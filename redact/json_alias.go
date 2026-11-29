package redact

import "strconv"

// unusedKeyWithin charges the suffix of each candidate before it is built, and
// stops with false when the charge fails, so an alias of a long key is never
// built once the budget is spent.
func unusedKeyWithin(
	key string, reserved map[string]bool, lastAlias map[string]int, charge func(int) bool,
) (string, bool) {
	for number := lastAlias[key] + 1; ; number++ {
		suffix := "_" + strconv.Itoa(number)
		if !charge(len(suffix)) {
			return "", false
		}
		candidate := key + suffix
		if !reserved[candidate] {
			reserved[candidate] = true
			lastAlias[key] = number
			return candidate, true
		}
	}
}
