//go:build linux

// Debian version comparison for the Linux updates
// driver (issue #72), duplicated from the agent-side
// updates.pending implementation: the helper must not
// import agent command packages, and the comparison must
// still be byte-identical to the admission checker's.
package helper

import "strings"

func updCompareDebianVersion(a, b string) (int, bool) {
	ea, ua, ra, okA := updSplitDebianVersion(a)
	eb, ub, rb, okB := updSplitDebianVersion(b)
	if !okA || !okB {
		return 0, false
	}
	if ea != eb {
		if ea < eb {
			return -1, true
		}
		return 1, true
	}
	if c := updVerrevcmp(ua, ub); c != 0 {
		return c, true
	}
	return updVerrevcmp(ra, rb), true
}

func updSplitDebianVersion(version string) (epoch uint64, upstream, revision string, ok bool) {
	if version == "" {
		return 0, "", "", false
	}
	rest := version
	if colon := strings.IndexByte(version, ':'); colon >= 0 {
		epochText := version[:colon]
		if epochText == "" || !updAllDigits(epochText) {
			return 0, "", "", false
		}
		value, parseOK := updParseEpoch(epochText)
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
	if dash := strings.LastIndexByte(rest, '-'); dash >= 0 {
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

func updParseEpoch(text string) (uint64, bool) {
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

func updAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func updVerrevcmp(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		for (ia < len(a) && !updIsDigit(a[ia])) || (ib < len(b) && !updIsDigit(b[ib])) {
			oa := updOrderOf(a, ia)
			ob := updOrderOf(b, ib)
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
		for ia < len(a) && a[ia] == '0' {
			ia++
		}
		for ib < len(b) && b[ib] == '0' {
			ib++
		}
		startA, startB := ia, ib
		for ia < len(a) && updIsDigit(a[ia]) {
			ia++
		}
		for ib < len(b) && updIsDigit(b[ib]) {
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

func updIsDigit(c byte) bool { return c >= '0' && c <= '9' }

func updOrderOf(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	c := s[i]
	switch {
	case updIsDigit(c):
		return 0
	case c == '~':
		return -1
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	default:
		return int(c) + 256
	}
}
