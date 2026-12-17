# Webhooks and events

Events are CloudEvents 1.0 envelopes, written in the same database transaction as the change and delivered by the worker to every active subscriber of the topic.

## Topics

| Topic | Event types |
| --- | --- |
| `consent.v1` | `consent.granted`, `consent.denied`, `consent.withdrawn`, `consent.expired`, `principal.reached_majority` |
| `erasure.v1` | `erasure.requested` (sent to the one system or processor concerned) |
| `breach.v1` | `breach.reported`, `breach.deadline` (with `regime` and `recipient` for per-law duties) |
| `privacy.v1` | `privacy.opt_out`, `privacy.opt_in` |
| `governance.v1` | `sdf.audit.due` |

Drills never send events.

## Delivery

`POST` to the subscriber's URL with these headers:

| Header | Value |
| --- | --- |
| `X-DPDP-Event-Id` | The event id, for de-duplication |
| `X-DPDP-Timestamp` | When this attempt was signed (ISO 8601) |
| `X-DPDP-Signature` | Hex HMAC-SHA256 of `<timestamp>.<body>` with the subscriber's secret |

Answer with any 2xx. Failures are retried with backoff. After 24 hours and at least 10 attempts the delivery is marked dead and shows in the dashboard. Only `http`/`https` URLs on allowed hosts are called, and redirects are never followed.

## Verifying a signature

```python
import hashlib, hmac

def valid(secret: bytes, headers, body: bytes) -> bool:
    expected = hmac.new(secret, headers["X-DPDP-Timestamp"].encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers["X-DPDP-Signature"])
```

Also reject timestamps older than a few minutes, and ignore event ids you have already processed.
