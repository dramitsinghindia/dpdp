# California Consumer Privacy Act, as amended by the CPRA, and CPPA regulations

Pack code: `ccpa` · Jurisdiction: US-CA · Regulator: California Privacy Protection Agency or the California Attorney General · Last checked against sources: **2026-12-17**

!!! note "Generated"
    This page is generated from `dpdp/regimes/ccpa.json` by `scripts/gen_docs.py`. Edit the pack, not this page.

## Legal bases

`consent`, `notice`, `contract`, `legal_obligation`

Children: Sale or sharing of data of consumers under 16 needs opt-in: from the consumer at 13 to 15, from a parent under 13 (Civ. Code 1798.120(c)).

## Rights and deadlines

| Request type | Right | Reference | Deadline | Extension | Acknowledge within |
| --- | --- | --- | --- | --- | --- |
| `access` | Right to know | Civ. Code 1798.110, Regs 7021 | 45 days | +45 days | 10 business days |
| `portability` | Right to know (portable copy) | Civ. Code 1798.130(a)(2)(B) | 45 days | +45 days | 10 business days |
| `erasure` | Right to delete | Civ. Code 1798.105, Regs 7021 | 45 days | +45 days | 10 business days |
| `correction` | Right to correct | Civ. Code 1798.106, Regs 7021 | 45 days | +45 days | 10 business days |
| `opt_out` | Do not sell or share my personal information | Civ. Code 1798.120, Regs 7026(f) | 15 business days | — | — |
| `limit_sensitive` | Limit the use of my sensitive personal information | Civ. Code 1798.121, Regs 7027 | 15 business days | — | — |

- The Global Privacy Control signal is honoured as an opt-out of sale and sharing.

## Breach and incident duties

| Recipient | Duty | Reference | Due | When |
| --- | --- | --- | --- | --- |
| `principals` | Notify affected California residents | Civ. Code 1798.82(a) | 30 days | unencrypted or key exposed |
| `attorney_general` | Send a sample notice to the Attorney General when over 500 California residents are notified | Civ. Code 1798.82 | 15 days after principals notified | over 500 residents |

## Notice checklist

- Categories of personal information and sensitive personal information collected (Regs 7012)
- Purposes for collecting and using each category (Regs 7012)
- Whether each category is sold or shared (Regs 7012)
- How long each category is kept (Civ. Code 1798.100(a)(3))
- A 'Do Not Sell or Share My Personal Information' link, or an alternative opt-out link (Regs 7013, 7015)
- A 'Limit the Use of My Sensitive Personal Information' link, where it applies (Regs 7014)
- That opt-out preference signals such as Global Privacy Control are honoured (Regs 7025)
- A link to the privacy policy (Regs 7011)

## Sources

- <https://cppa.ca.gov/regulations/pdf/cppa_regs.pdf>
- <https://cppa.ca.gov/regulations/pdf/ccpa_statute_eff_20260101.pdf>
- Cal. Civ. Code 1798.82 as amended by SB 446 (in force 1 January 2026)
