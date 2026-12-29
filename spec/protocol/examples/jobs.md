# Job poll example

`GET /v1/jobs` over mTLS (256 KiB response cap, at most 10 envelopes).
The envelope below is the TEST-ONLY valid vector envelope, signed by the
pinned TEST-ONLY job-signing key.

Response `200`:

```json
{
  "protocol_version": "1",
  "server_time": "2026-12-29T10:05:00Z",
  "jobs": [
{
  "payloadType": "application/vnd.sealrun.job.v1+json",
  "payload": "eyJjYXRhbG9ndWVfdmVyc2lvbiI6MSwiY29tbWFuZF9pZCI6InN5c3RlbS5pbmZvIiwiZXhwaXJlc19hdCI6IjIwMjYtMTItMjlUMTA6MzA6MDBaIiwiaXNzdWVkX2F0IjoiMjAyNi0xMi0yOVQxMDowMDowMFoiLCJqb2JfaWQiOiI5YjFjMmQzZS00ZjVhLTRiNmMtOGQ3ZS0wMDAwMDAwMDAwMDEiLCJtYWNoaW5lX2lkIjoiM2Y2YjJjMWUtOGE0ZC00ZTVmLTlhMGItMWMyZDNlNGY1YTZiIiwibm9uY2UiOiI3NTRlYmMzMWY4ZTE1YWY0NzIwODYxY2U2NzVhZTNiZTQwNzAxZDdhZGI1OTM3NTgyYWU1N2MxNGVjYWE4YjI5IiwicGFyYW1ldGVycyI6e30sInByb3RvY29sX3ZlcnNpb24iOiIxIiwicmVxdWVzdGVkX3RpbWVvdXRfc2Vjb25kcyI6MzB9",
  "signatures": [
    {
      "keyid": "1d6b4cd6ca0e81e4b0d9b0f3a4de8207df98e4f0c57615ba18a317342161febe",
      "sig": "vJ4e4bwkRTPu4o0Sp+LdAnRxHYVXs4tXm6MECFOmdz/sbqShoNHTR5i1GaVAE5oIxOhler1Xb//OtQaVBFxbAw=="
    }
  ]
}
  ]
}
```

Decoded payload (`payload` above, base64) — note there is no script, shell
or execution-definition field anywhere; `parameters` is validated later
against the catalogue schema:

```json
{
  "catalogue_version": 1,
  "command_id": "system.info",
  "expires_at": "2026-12-29T10:30:00Z",
  "issued_at": "2026-12-29T10:00:00Z",
  "job_id": "9b1c2d3e-4f5a-4b6c-8d7e-000000000001",
  "machine_id": "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b",
  "nonce": "754ebc31f8e15af4720861ce675ae3be40701d7adb5937582ae57c14ecaa8b29",
  "parameters": {},
  "protocol_version": "1",
  "requested_timeout_seconds": 30
}
```

Per-job failures inside a well-framed batch reject only that job
(`job_signature_invalid`, `job_unknown_key`, `job_wrong_target`,
`job_expired`, `job_invalid`); more than 10 envelopes rejects the whole
batch. See `../vectors/job-vectors.json`.
