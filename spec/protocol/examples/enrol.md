# Enrolment example

`POST /v1/enrol` over pinned-CA TLS. The enrolment token travels **only**
in the `Authorization` header; this example uses the literal placeholder
`<enrolment-token>` (the conformance vector uses a TEST-ONLY token value).
The CSR below is the TEST-ONLY vector CSR (machine key reproducible from
the public seed in `../README.md` §14).

Request (16 KiB cap):

```http
POST /v1/enrol HTTP/1.1
Content-Type: application/json
Authorization: Bearer <enrolment-token>
```

```json
{
  "agent_version": "0.1.0-test",
  "arch": "arm64",
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\nMIIBBTCBuAIBADAvMS0wKwYDVQQDEyQzZjZiMmMxZS04YTRkLTRlNWYtOWEwYi0x\nYzJkM2U0ZjVhNmIwKjAFBgMrZXADIQCCcOtcNvFMOQlrn9grhzmpQg30xB6TemGf\n4yrtLzmWrqBWMFQGCSqGSIb3DQEJDjFHMEUwQwYDVR0RBDwwOoY4dXJuOnNlYWxy\ndW46bWFjaGluZTozZjZiMmMxZS04YTRkLTRlNWYtOWEwYi0xYzJkM2U0ZjVhNmIw\nBQYDK2VwA0EAIwlEq561jBnZfowBLAWZgFxmAf+8EAolWRTisIMdBVi0f/l0z3En\nwpJ7wUvT5P+w0I7f3xFe1ZyTY+mV19b3Cg==\n-----END CERTIFICATE REQUEST-----\n",
  "machine_id": "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b",
  "platform": "linux",
  "protocol_version": "1"
}
```

Response `201` (32 KiB cap). PEM bodies are the TEST-ONLY vector values
(shortened here at line level only by folding; see
`../vectors/enrol-vectors.json` for the exact bytes):

```json
{
  "ca_bundle_pem": "-----BEGIN CERTIFICATE-----\nMIIBQzCB9qADAgECAgID6TAFBgMrZXAwKTEnMCUGA1UEAxMeU2VhbHJ1biBURVNU\nLU9OTFkgZW5yb2xtZW50IENBMB4XDTI2MDEwMTAwMDAwMFoXDTI3MDEwMTAwMDAw\nMFowKTEnMCUGA1UEAxMeU2VhbHJ1biBURVNULU9OTFkgZW5yb2xtZW50IENBMCow\nBQYDK2VwAyEAEztI3/HqwK1qdxsTxGnKZS39jweUK8OU3SZ1JCVkGQGjQjBAMA4G\nA1UdDwEB/wQEAwICBDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBQ0JS0Al34r\nYEYHH1Bdka4utTJFazAFBgMrZXADQQB+VKYPYVaIKxS6J737RlLBd/AYQVX+KPW9\neXWBD1vuh59wZRS68lZbx1QhFN0Zmj4MqL0perWASV97hLreeKgE\n-----END CERTIFICATE-----\n",
  "certificate_not_after": "2027-06-29T10:00:00Z",
  "client_certificate_pem": "-----BEGIN CERTIFICATE-----\nMIIBlzCCAUmgAwIBAgICB9IwBQYDK2VwMCkxJzAlBgNVBAMTHlNlYWxydW4gVEVT\nVC1PTkxZIGVucm9sbWVudCBDQTAeFw0yNjEyMjkwMDAwMDBaFw0yNzA2MjkxMDAw\nMDBaMC8xLTArBgNVBAMTJDNmNmIyYzFlLThhNGQtNGU1Zi05YTBiLTFjMmQzZTRm\nNWE2YjAqMAUGAytlcAMhAIJw61w28Uw5CWuf2CuHOalCDfTEHpN6YZ/jKu0vOZau\no4GOMIGLMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAfBgNV\nHSMEGDAWgBQ0JS0Al34rYEYHH1Bdka4utTJFazBDBgNVHREEPDA6hjh1cm46c2Vh\nbHJ1bjptYWNoaW5lOjNmNmIyYzFlLThhNGQtNGU1Zi05YTBiLTFjMmQzZTRmNWE2\nYjAFBgMrZXADQQC9CNdtaFaNEVN6phh0k2yzE9gDl9VpJ/ztfFy1cx3xt0OdIT7J\n3LOi2oiRVNqc3XzIMgb2QKucpEKBEwZWxAUH\n-----END CERTIFICATE-----\n",
  "job_signing_key_id": "1d6b4cd6ca0e81e4b0d9b0f3a4de8207df98e4f0c57615ba18a317342161febe",
  "job_signing_public_key": "7XGDYd/WbV4fx2TiT1ZRA/tJSEK7u8+gg6yXDEjjsdw=",
  "machine_id": "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b",
  "protocol_version": "1",
  "server_time": "2026-12-29T10:00:00Z"
}
```

Failure shape is the common error body (`errors.md`), e.g. `401` with code
`enrolment_rejected` when the token is invalid, expired or replayed —
deliberately indistinguishable. The response contains **no catalogue-key
field**: catalogue trust anchors stay locally configured (ADR 0002 root
separation), and unknown-field rejection enforces that.
