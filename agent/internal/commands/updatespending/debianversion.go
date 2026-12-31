package updatespending

// Debian version comparison (Debian Policy 5.6.12), pure
// and fuzzed. Format: [epoch:]upstream[-debian_revision],
// epoch defaulting to 0 and an absent revision comparing
// equal to revision "0".

// compareDebianVersion compares two version strings and
// reports -1, 0 or 1. The second result is false when
// either string is not a well-formed Debian version
// (empty, non-digit epoch, or an upstream part that does
// not start with a digit).
func compareDebianVersion(a, b string) (int, bool) {
	ea, ua, ra, okA := splitDebianVersion(a)
	eb, ub, rb, okB := splitDebianVersion(b)
	if !okA || !okB {
		return 0, false
	}
	if ea != eb {
		if ea < eb {
			return -1, true
		}
		return 1, true
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c, true
	}
	return verrevcmp(ra, rb), true
}

func splitDebianVersion(version string) (epoch uint64, upstream, revision string, ok bool) {
	if version == "" {
		return 0, "", "", false
	}
	rest := version
	if colon := indexByte(version, ':'); colon >= 0 {
		epochText := version[:colon]
		if epochText == "" || !allDigits(epochText) {
			return 0, "", "", false
		}
		value, parseOK := parseEpoch(epochText)
		if !parseOK {
			return 0, "", "", false
		}
		epoch = value
		rest = version[colon+1:]
	}
	if rest == "" || rest[0] < '0' || rest[0] > '9' {
		return 0, "", "", false
	}
	upstream = rest
	revision = "0"
	if dash := lastIndexByte(rest, '-'); dash >= 0 {
		upstream = rest[:dash]
		revision = rest[dash+1:]
		if revision == "" {
			revision = "0"
		}
	}
	if upstream == "" {
		return 0, "", "", false
	}
	return epoch, upstream, revision, true
}

func parseEpoch(text string) (uint64, bool) {
	var value uint64
	for i := 0; i < len(text); i++ {
		digit := uint64(text[i] - '0')
		if value > (1<<64-1-digit)/10 {
			return 0, false
		}
		value = value*10 + digit
	}
	return value, true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

func lastIndexByte(s string, c byte) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == c {
			return i
		}
	}
	return -1
}

// verrevcmp compares one upstream or revision component
// by alternating non-digit and digit runs.
func verrevcmp(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		// Non-digit runs.
		for (ia < len(a) && !isDigit(a[ia])) || (ib < len(b) && !isDigit(b[ib])) {
			oa := orderOf(a, ia)
			ob := orderOf(b, ib)
			if oa != ob {
				if oa < ob {
					return -1
				}
				return 1
			}
			if ia < len(a) {
				ia++
			}
			if ib < len(b) {
				ib++
			}
		}
		// Digit runs: strip leading zeros, longer run wins,
		// then lexicographic on the stripped digits.
		for ia < len(a) && a[ia] == '0' {
			ia++
		}
		for ib < len(b) && b[ib] == '0' {
			ib++
		}
		startA, startB := ia, ib
		for ia < len(a) && isDigit(a[ia]) {
			ia++
		}
		for ib < len(b) && isDigit(b[ib]) {
			ib++
		}
		runA := a[startA:ia]
		runB := b[startB:ib]
		if len(runA) != len(runB) {
			if len(runA) < len(runB) {
				return -1
			}
			return 1
		}
		if runA != runB {
			if runA < runB {
				return -1
			}
			return 1
		}
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// orderOf is the Debian character order for non-digit
// comparison: '~' sorts before everything (including the
// end of the string), letters sort before all other
// non-digit characters, and the end of the string sorts
// before any real character.
func orderOf(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case isDigit(c):
		return 0
	case c == '~':
		return -1
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	default:
		return int(c) + 256
	}
}
