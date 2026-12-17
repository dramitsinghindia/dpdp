# UK GDPR and Data Protection Act 2018, as amended by the Data (Use and Access) Act 2025

Pack code: `uk_gdpr` · Jurisdiction: UK · Regulator: Information Commissioner's Office (ICO) · Last checked against sources: **2026-12-17**

!!! note "Generated"
    This page is generated from `dpdp/regimes/uk_gdpr.json` by `scripts/gen_docs.py`. Edit the pack, not this page.

## Legal bases

`consent`, `contract`, `legal_obligation`, `vital_interests`, `public_task`, `legitimate_interests`

Children: Data Protection Act 2018 section 9: 13 for information society services.

## Rights and deadlines

| Request type | Right | Reference | Deadline | Extension | Acknowledge within |
| --- | --- | --- | --- | --- | --- |
| `access` | Right of access | Art. 15 | 1 month | +2 months | — |
| `correction` | Right to rectification | Art. 16 | 1 month | +2 months | — |
| `completion` | Right to have incomplete data completed | Art. 16 | 1 month | +2 months | — |
| `erasure` | Right to erasure | Art. 17 | 1 month | +2 months | — |
| `restriction` | Right to restriction of processing | Art. 18 | 1 month | +2 months | — |
| `portability` | Right to data portability | Art. 20 | 1 month | +2 months | — |
| `objection` | Right to object | Art. 21 | 1 month | +2 months | — |
| `grievance` | Complaint to the controller | Art. 12, 77 | 1 month | +2 months | — |

- Deadlines that fall on a weekend or a listed holiday move to the next working day.
- The clock can be paused while you wait for information you reasonably need (`POST /v1/rights/requests/{id}/await-requester`, then `/resume`).

## Breach and incident duties

| Recipient | Duty | Reference | Due | When |
| --- | --- | --- | --- | --- |
| `regulator` | Notify the ICO, unless the breach is unlikely to result in a risk | UK GDPR Art. 33(1) | 72 hours | always |
| `principals` | Tell data subjects without undue delay when the risk is high | UK GDPR Art. 34 | without undue delay | high risk |

## Notice checklist

- Identity and contact details of the controller and its representative (Art. 13(1)(a))
- Contact details of the DPO, where there is one (Art. 13(1)(b))
- Purposes and the legal basis for each (Art. 13(1)(c))
- The legitimate interests pursued, where that is the basis (Art. 13(1)(d))
- Recipients or categories of recipients (Art. 13(1)(e))
- Transfers to third countries and the safeguards used (Art. 13(1)(f))
- How long the data is kept, or the criteria (Art. 13(2)(a))
- The rights of access, rectification, erasure, restriction, objection and portability (Art. 13(2)(b))
- The right to withdraw consent at any time (Art. 13(2)(c))
- The right to complain to the ICO (Art. 13(2)(d))
- Any automated decision-making, including profiling, and its logic (Art. 13(2)(f))

## Sources

- <https://www.legislation.gov.uk/eur/2016/679/article/12A>
- <https://ico.org.uk/for-the-public/time-limits-for-responding-to-data-protection-rights-requests>
- Article 12A (in force 5 February 2026): period starts at the latest of receipt, ID or fee; clock pauses while the controller waits for information it reasonably needs
