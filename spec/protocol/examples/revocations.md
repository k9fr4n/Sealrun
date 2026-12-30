# Revocations example

`GET /v1/revocations` over mTLS (1 MiB response cap, 256 KiB per
envelope). Request headers are exactly `Accept: application/json`,
`User-Agent: sealrun/<agent_version>` and `X-Request-Id: <UUIDv4>`;
no query, body or conditional validator. The server is a courier:
the wrapper asserts nothing and every envelope stands on its own
signature.

Response `200` — strict wrapper (`schemas/revocations-response.json`),
at most five DSSE envelopes, one per role. Payload shape is
`schemas/revocation-list-payload.json`:

```json
{
  "lists": [
    {
      "payload": "eyJmb3JtYXRfdmVyc2lvbiI6MSwicm9vdF9yb2xlIjoiY2F0YWxvZ3VlIiwic2lnbmVyX2tleV9pZCI6ImFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEiLCJsaXN0X3ZlcnNpb24iOjMsImlzc3VlZF9hdCI6IjIwMjYtMTItMjlUMTA6MDA6MDBaIiwibmV4dF91cGRhdGUiOiIyMDI2LTEyLTMwVDEwOjAwOjAwWiIsImVudHJpZXMiOltdfQ==",
      "payloadType": "application/vnd.sealrun.revocations.v1+json",
      "signatures": [
        {
          "keyid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          "sig": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        }
      ]
    }
  ],
  "protocol_version": "1"
}
```

The decoded payload is
`{"format_version":1,"root_role":"catalogue","signer_key_id":"aaa…(64 hex)","list_version":3,"issued_at":"2026-12-29T10:00:00Z","next_update":"2026-12-30T10:00:00Z","entries":[]}`
(TEST-ONLY shape example; the signature shown is a placeholder and
verifies against no key). Acceptance, anti-rollback, staleness and
the exact wire contract are specified in
[`docs/revocation.md`](../../../docs/revocation.md) and the protocol
specification §2.
