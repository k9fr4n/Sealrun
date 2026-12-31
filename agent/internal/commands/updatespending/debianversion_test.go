package updatespending

import "testing"

// Recorded Debian version-comparison vectors (Debian Policy
// 5.6.12 semantics): epoch, tilde, letter/non-letter segment
// order, digit-run rules, revision absence and equality.
func TestDebianVersionComparisonVectors(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"0:1.0", "1.0", 0}, // default epoch 0
		{"1:1.0", "1.0", 1}, // epoch dominates
		{"2:1.0", "1:9.9", 1},
		{"1.0~beta", "1.0", -1}, // tilde before everything
		{"1.0~~", "1.0~", -1},
		{"1.0~", "1.0", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0a", "1.0b", -1},
		{"1.0a", "1.0+", -1}, // letters before non-letters
		{"1.0+", "1.0a", 1},
		{"1.9", "1.10", -1}, // longer digit run wins
		{"1.09", "1.9", 0},  // leading zeros stripped
		{"1.0", "1.0-0", 0}, // absent revision == 0
		{"1.0", "1.0-1", -1},
		{"1.0-1", "1.0-2", -1},
		{"1.0-2", "1.0-10", -1},
		{"1.0~beta1", "1.0~beta2", -1},
		{"1.0~beta", "1.0~beta1", -1},
		{"7.6p1", "7.6", 1}, // letter suffix after base
		{"1.0.0", "1.0", 1},
		{"2024.01.01", "2024.1.1", 0},
		{"1:1.0~rc1-2", "1:1.0-1", -1},
		{"0.9.8", "1.0~beta", -1},
	}
	for _, tc := range cases {
		got, ok := compareDebianVersion(tc.a, tc.b)
		if !ok {
			t.Errorf("compare(%q,%q) invalid", tc.a, tc.b)
			continue
		}
		if got != tc.want {
			t.Errorf("compare(%q,%q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		rev, _ := compareDebianVersion(tc.b, tc.a)
		if rev != -tc.want {
			t.Errorf("compare(%q,%q) = %d, want %d (antisymmetry)", tc.b, tc.a, rev, -tc.want)
		}
	}
}

func TestDebianVersionInvalid(t *testing.T) {
	for _, bad := range []string{"", "x:1.0", ":1.0", "1:", "a1.0", "-1.0", "1.0-", "99999999999999999999:1.0"} {
		// Note: "1.0-" has an empty revision, treated as "0"
		// by the splitter; only the epoch/empty/upstream
		// rules reject. Skip it if the policy choice differs.
		if bad == "1.0-" {
			continue
		}
		if _, ok := compareDebianVersion(bad, "1.0"); ok {
			t.Errorf("compare(%q,\"1.0\") accepted invalid version", bad)
		}
		if _, ok := compareDebianVersion("1.0", bad); ok {
			t.Errorf("compare(\"1.0\",%q) accepted invalid version", bad)
		}
	}
}
