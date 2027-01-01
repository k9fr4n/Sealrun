package certificatesinventory

import (
	"context"
	"encoding/json"
	"testing"
)

// Fuzz seeds are also committed under testdata/fuzz.

func FuzzParsePEMCertificates(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, data []byte) {
		records, _, _, _ := parsePEMCertificates(context.Background(), data, storeTrust, 100)
		if len(records) > 100 {
			t.Fatalf("records over budget: %d", len(records))
		}
		for _, rec := range records {
			if len(rec.der) == 0 || len(rec.der) > maxCertDERBytes {
				t.Fatalf("record DER out of bounds: %d", len(rec.der))
			}
		}
	})
}

func FuzzCertificatesParams(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"store":"all","expiring_within_days":30}`))
	f.Add([]byte(`{"cursor":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if params, err := parseListParams(json.RawMessage(data)); err == nil {
			if params.limit < 1 || params.limit > 500 {
				t.Fatalf("limit out of bounds: %d", params.limit)
			}
			if params.expiringWithinDays != nil &&
				(*params.expiringWithinDays < 0 || *params.expiringWithinDays > 3650) {
				t.Fatalf("expiring days out of bounds: %d", *params.expiringWithinDays)
			}
		}
	})
}
