# Heartbeat example

`POST /v1/heartbeat` over mTLS (16 KiB cap each way). Values are the
TEST-ONLY conformance vector values.

Request — liveness and minimal state only; no inventory, no secrets:

```json
{
  "agent_version": "0.1.0-test",
  "capabilities": [
    "heartbeat.v1"
  ],
  "catalogue_version": 2,
  "jobs": {
    "completed_total": 3,
    "failed_total": 0,
    "rejected_total": 1
  },
  "machine_id": "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b",
  "protocol_version": "1",
  "sent_at": "2026-12-29T10:00:00Z",
  "uptime_seconds": 3600
}
```

Response `200` — hints only. `next_heartbeat_seconds` is clamped by the
agent to 30..300 s; `catalogue_version` and `jobs_available` are hints,
never instructions. Nothing here can push a command, URL, configuration
or policy:

```json
{
  "catalogue_version": 2,
  "jobs_available": false,
  "next_heartbeat_seconds": 60,
  "protocol_version": "1",
  "server_time": "2026-12-29T10:00:01Z"
}
```
