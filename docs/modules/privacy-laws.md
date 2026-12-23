# Other privacy laws

Code: `dpdp/modules/privacy.py`, `dpdp/regimes/`.

![The Laws page](../assets/screenshots/console-laws.png)
*The Laws page.*

Turn laws on in the console's **Laws** page or with:

```http
PUT /v1/admin/regimes
{"regimes": ["dpdp", "gdpr", "ccpa"]}
```

The first privacy law in the list is the default for new rights requests. With only `dpdp` on, nothing behaves differently from a DPDP-only installation. A law cannot be turned off while active purposes rely on a legal basis only that law allows.

What changes when a law is on:

- **Purposes** may use its legal bases (see [Consent](consent.md#purposes)).
- **Rights requests** may be made under it, with its deadlines, extensions and pauses (see [Rights](rights.md)).
- **Breaches** get its notification duties (see [Breaches](breach.md#duties-under-other-laws)).
- **CCPA opt-outs**: `POST /v1/privacy/opt-outs` records "do not sell or share", "limit sensitive" or a GDPR objection. They are idempotent, they work even for someone you hold nothing else on, and they are sent on the `privacy.v1` topic with the date downstream systems must comply by (15 business days). `GET /v1/privacy/opt-outs?principal_ref=` returns the status so your site can show it. Opting back in is the person's own action (`/revoke`).
- **Global Privacy Control**: pass `gpc=true` to `verify` when the browser sent `Sec-GPC: 1`. Sale and sharing purposes are denied and the opt-out is recorded.

The deadlines for each law are on the [law pages](../laws/index.md).
