package redact

type byteMatcher struct {
	forward *automaton
	reverse *automaton
}

func newByteMatcher(values []string) *byteMatcher {
	return &byteMatcher{
		forward: newAutomaton(values, false),
		reverse: newAutomaton(values, true),
	}
}

func newAutomaton(values []string, reverse bool) *automaton {
	builder := newTrieBuilder()
	var tokens []uint16
	for _, value := range values {
		tokens = tokens[:0]
		for i := range len(value) {
			index := i
			if reverse {
				index = len(value) - 1 - i
			}
			tokens = append(tokens, uint16(value[index]))
		}
		builder.add(tokens)
	}
	return builder.build(256, false)
}

func (r *Redactor) matchLengths(value string, cut int) []int {
	if r == nil {
		return nil
	}
	return matchLengthsWith(r.matcher, value, cut)
}

func matchLengthsWith(matcher *byteMatcher, value string, cut int) []int {
	if matcher == nil || cut == 0 {
		return nil
	}
	root := matcher.reverse
	state := uint32(0)
	var lengths []int
	for index := len(value) - 1; index >= 0; index-- {
		state = root.next(state, uint16(value[index]))
		if longest := root.longest[state]; index < cut && longest != 0 {
			lengths = recordMatchLength(lengths, index, int(longest))
		}
	}
	return lengths
}

func recordMatchLength(lengths []int, index, length int) []int {
	if len(lengths) <= index {
		lengths = append(lengths, make([]int, index+1-len(lengths))...)
	}
	lengths[index] = max(lengths[index], length)
	return lengths
}
