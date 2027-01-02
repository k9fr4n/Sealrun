package updatesinstall

import (
	"encoding/json"
	"strings"
	"testing"
)

// Seeds are the in-code f.Add calls below, replayed by go test;
// a testdata/fuzz corpus is committed only where one exists
// (e.g. a minimised crash seed).

func FuzzParseAdmissionContext(f *testing.F) {
	f.Add([]byte(`{"window_ends_at":"2026-12-30T18:00:00Z","source":"packagekit","items":[{"category":"security","candidate_version":"1.0","admission":"installable"}]}`))
	f.Add([]byte(`{"window_ends_at":"2026-12-30T18:00:00Z","items":[{"admission":"bogus"}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte{0xff, 0xfe, '{', '}'})
	f.Add([]byte("{\"window_ends_at\":\"\x01\",\"items\":[{\"admission\":\"installable\"}]}"))
	f.Add([]byte(`{"window_ends_at":"2026-12-30T18:00:00Z","items":[{"admission":"installab`))
	f.Add([]byte(`{"window_ends_at":"` + strings.Repeat("x", 70000) + `","items":[{"admission":"installable"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		ctx, ok := ParseAdmissionContext(json.RawMessage(data))
		if !ok {
			return
		}
		if ctx.WindowEndsAt == "" || len(ctx.Items) == 0 {
			t.Fatalf("accepted context is empty: %+v", ctx)
		}
		for _, item := range ctx.Items {
			switch item.Admission {
			case AdmissionInstallable, AdmissionAlreadyPresent, AdmissionNotApplicable, AdmissionCategoryForbidden:
			default:
				t.Fatalf("admission outside vocabulary: %q", item.Admission)
			}
		}
	})
}
