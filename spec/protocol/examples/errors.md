# Error examples

Common error body (`../schemas/error.json`, 4 KiB cap). `message` is
diagnostic only; clients branch on `code` and HTTP status, never on text.
No secret, parameter value or token ever appears in either field.

`401` on enrolment (token invalid/expired/replayed are
indistinguishable):

```json
{
  "protocol_version": "1",
  "request_id": "a1b2c3d4-5e6f-4a7b-9c8d-7e6f5a4b3c2d",
  "error": { "code": "enrolment_rejected", "message": "enrolment rejected", "retryable": false }
}
```

`400` for a malformed job/result/envelope at the HTTP layer:

```json
{
  "protocol_version": "1",
  "request_id": "a1b2c3d4-5e6f-4a7b-9c8d-7e6f5a4b3c2d",
  "error": { "code": "job_invalid", "message": "malformed input", "retryable": false }
}
```

**Anti-example — never do this.** Embedding a parameter value (or any
secret) in a diagnostic message leaks data the protocol promises not to
expose:

```json
{
  "protocol_version": "1",
  "request_id": "a1b2c3d4-5e6f-4a7b-9c8d-7e6f5a4b3c2d",
  "error": { "code": "job_invalid", "message": "bad parameter value <redacted>", "retryable": false }
}
```

(The placeholder above stands for a real value in this anti-example;
correct messages name the field, never its value.)
