# Result submission example

`POST /v1/jobs/{job_id}/result` over mTLS (1 MiB request cap). The body
is one DSSE envelope signed with the TEST-ONLY machine identity key; the
decoded payload follows. The idempotency key is computed
(`job_id` + `:` + SHA-256 of the exact payload bytes,
`4454d5157c02eca58c7c933532eb03886c00b029bee17e78b263aaa6e1fe0741` for this payload) and is **never** a payload field.

Request body:

```json
{
  "payloadType": "application/vnd.sealrun.result.v1+json",
  "payload": "eyJhZ2VudF92ZXJzaW9uIjoiMC4xLjAtdGVzdCIsImNhdGFsb2d1ZV92ZXJzaW9uIjoxLCJjb21tYW5kX2lkIjoic3lzdGVtLmluZm8iLCJkYXRhIjp7Im9zIjoibGludXgifSwiZXJyb3IiOm51bGwsImV4aXRfY29kZSI6MCwiZmluaXNoZWRfYXQiOiIyMDI2LTEyLTI5VDEwOjAwOjAyWiIsImpvYl9pZCI6IjliMWMyZDNlLTRmNWEtNGI2Yy04ZDdlLTAwMDAwMDAwMDAwMSIsIm1hY2hpbmVfaWQiOiIzZjZiMmMxZS04YTRkLTRlNWYtOWEwYi0xYzJkM2U0ZjVhNmIiLCJwcm90b2NvbF92ZXJzaW9uIjoiMSIsInN0YXJ0ZWRfYXQiOiIyMDI2LTEyLTI5VDEwOjAwOjAwWiIsInN0YXR1cyI6InN1Y2Nlc3MiLCJzdGRlcnIiOiIiLCJzdGRvdXQiOiIifQ==",
  "signatures": [
    {
      "keyid": "9d4bfbb01e492ed13105679bc341c2907fa0aac6dc4595ca3bca9c8b3c5317aa",
      "sig": "5SKsQemO1xqqAxGqDr65vRJBbCZBY/lnyGLaclyuWB9NP15NEuDnq7SwsplJCW68HZyIq0ElUgp2TxIh8GqlCQ=="
    }
  ]
}
```

Decoded payload (`error` is present and exactly `null` on success):

```json
{
  "agent_version": "0.1.0-test",
  "catalogue_version": 1,
  "command_id": "system.info",
  "data": {
    "os": "linux"
  },
  "error": null,
  "exit_code": 0,
  "finished_at": "2026-12-29T10:00:02Z",
  "job_id": "9b1c2d3e-4f5a-4b6c-8d7e-000000000001",
  "machine_id": "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b",
  "protocol_version": "1",
  "started_at": "2026-12-29T10:00:00Z",
  "status": "success",
  "stderr": "",
  "stdout": ""
}
```

Acknowledgement `200` (4 KiB cap). A byte-identical retransmission
answers `409` with the same body shape and `status: "duplicate"`; a
conflicting payload for the same `job_id` answers `409` echoing the
originally recorded `result_sha256`:

```json
{
  "protocol_version": "1",
  "job_id": "9b1c2d3e-4f5a-4b6c-8d7e-000000000001",
  "result_sha256": "4454d5157c02eca58c7c933532eb03886c00b029bee17e78b263aaa6e1fe0741",
  "status": "stored",
  "server_time": "2026-12-29T10:00:03Z"
}
```
