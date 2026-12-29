# Catalogue synchronisation example

`GET /v1/catalogue` over mTLS. The `200` body is exactly the v0.1 DSSE
catalogue envelope (byte-for-byte the `spec/catalogue/` file format); it is
not duplicated here — the accepted example envelope is `valid-v2` in
[`spec/catalogue/test-vectors.json`](../../catalogue/test-vectors.json),
and `../vectors/catalogue-vectors.json` references it for protocol v1.

Conditional request (validator is the quoted lowercase-hex SHA-256 of the
accepted catalogue payload):

```http
GET /v1/catalogue HTTP/1.1
If-None-Match: "<64 lowercase hex payload SHA-256>"
```

Responses:

- `304 Not Modified` with an empty body — the accepted catalogue is
  current.
- `200 OK`, `Content-Type: application/json`, body = the v0.1 DSSE
  envelope with `payloadType` exactly
  `application/vnd.sealrun.catalogue.v1+json`, exactly one signature. The
  agent verifies the signature against its *locally configured* catalogue
  trust store and applies anti-rollback before accepting; the mTLS channel
  adds no trust, and no trust material is ever delivered by this endpoint.
- Failure bodies use the common error shape (`errors.md`); an oversized
  body (> 1 MiB) is a transport-class failure, never a partial parse.
