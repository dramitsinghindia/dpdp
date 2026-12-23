# Governance, SDF and audit

DPDP Section 10, Rule 13. Code: `dpdp/modules/governance.py`.

![Algorithms and fairness tests, the annual DPIA and audit cycle, and the text scanner](../assets/screenshots/console-governance.png)
*Algorithms and fairness tests, the annual DPIA and audit cycle, and the text scanner.*

![The audit log, its hash-chain check and the signed evidence export](../assets/screenshots/console-audit.png)
*The audit log, its hash-chain check and the signed evidence export.*

- **DPIAs** (`POST /v1/dpias`, `/decision`): templates for a new purpose, new technology, large-scale processing, children's data and the annual SDF review, with an approval gate that lists unanswered questions.
- **Algorithm register** (`/v1/algorithms`) and **fairness tests**: disparate impact (the four-fifths rule), demographic parity, equal opportunity and false-positive-rate gaps per protected attribute. Results are append-only. `scripts/fairness_check.py` computes them from a CSV on your side and sends only the counts.
- **Annual SDF audit cycle** (`/v1/sdf/audit-cycles`): for Significant Data Fiduciaries the worker keeps a 12-month cycle open, reminds the DPO 60, 30 and 7 days before it is due, drafts the annual DPIA with the period's facts, seals the evidence bundle, and opens the next cycle when the DPO closes this one with the auditor's report.
- **Dashboard** (`GET /v1/dashboard`): open and overdue requests, breach clocks, unacknowledged withdrawals, dead webhooks and more.
- **Audit log** (`GET /v1/audit/events`, `GET /v1/audit/verify`) and a signed **audit export** (`GET /v1/audit/export`, JSON or PDF). With `include_events=true`, anyone can check it offline:

```bash
python scripts/verify_audit_export.py bundle.json --pubkey fiduciary-signing-key.pem
```

The verifier needs only Python and `cryptography`. It checks the bundle signature against a key you pin, recomputes the hash chain, and verifies every signed checkpoint.
