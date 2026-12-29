package operatorauth

// Canonicalisation known-answer tests. Expected canonical bytes
// and digests below were computed independently of this
// implementation (Python json.dumps(sort_keys=True,
// separators=(',',':'), ensure_ascii=False) + hashlib SHA-256),
// then pinned as literals.

import (
	"encoding/json"
	"testing"
)

func TestCanonicalParametersKnownAnswers(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantCanon  string
		wantDigest string
	}{
		{"key ordering", `{"b":2,"a":1}`, `{"a":1,"b":2}`, "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"},
		{"string escapes", `{"s":"a\"b\\c\nd\te\u0001f\u00e9"}`, "{\"s\":\"a\\\"b\\\\c\\nd\\te\\u0001fé\"}", "a18d5077db1aede8b1011997ba738ec2e41a3e0b39ceb1ab17e1f2f989dc6e64"},
		{"negative zero canonicalises to zero", `{"n":-0}`, `{"n":0}`, "f3013f933b9fb80ab6d995e7ad9da36f683837ba1d81e950c943d40111eac2f0"},
		{"array order preserved, bool and null", `{"c":null,"a":[3,1,2],"b":true}`, `{"a":[3,1,2],"b":true,"c":null}`, "83edfb89a30911ee4ec3aed35229ef57b08b7c45c8c0656e210ed3e33838cc64"},
		{"absent optional stays absent", `{"name":"svc"}`, `{"name":"svc"}`, "7e6a8f2cd01c403b863fae03341d370154bfb9a5c8d55c2dc8b41fdac244821b"},
		{"unicode key order by code point", `{"é":1,"e":2,"Z":3}`, `{"Z":3,"e":2,"é":1}`, "296eddcfab96cda8a8310adbc82430c08592083c6fcc7f74873df6ce62b35e2f"},
		{"empty object", `{}`, `{}`, "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			digest, canonical, err := ParametersDigest(json.RawMessage(tc.raw))
			if err != nil {
				t.Fatalf("ParametersDigest(%s): %v", tc.raw, err)
			}
			if string(canonical) != tc.wantCanon {
				t.Errorf("canonical = %q, want %q", canonical, tc.wantCanon)
			}
			if digest != tc.wantDigest {
				t.Errorf("digest = %q, want %q", digest, tc.wantDigest)
			}
		})
	}
}

func TestCanonicalParametersRejectsNonIntegerNumbers(t *testing.T) {
	for _, raw := range []string{
		`{"n":1.5}`, `{"n":1e2}`, `{"n":2.0}`, `{"n":-0.5}`, `{"a":[1,2.5]}`,
	} {
		if _, _, err := ParametersDigest(json.RawMessage(raw)); err == nil {
			t.Errorf("ParametersDigest(%s) succeeded, want non-integer error", raw)
		}
	}
}

func TestCanonicalParametersRejectsDuplicateKeys(t *testing.T) {
	if _, _, err := ParametersDigest(json.RawMessage(`{"a":1,"a":2}`)); err == nil {
		t.Error("duplicate keys accepted, want error")
	}
}
