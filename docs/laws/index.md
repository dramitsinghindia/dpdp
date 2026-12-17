# How law packs work

Each law is a JSON **rule pack** in `dpdp/regimes/`. The code only interprets packs, so supporting a new law is mostly a new pack plus tests.

| Pack | Kind | Page |
| --- | --- | --- |
| `dpdp` | privacy | [India: DPDP Act and Rules](dpdp.md) |
| `gdpr` | privacy | [EU GDPR](gdpr.md) |
| `uk_gdpr` | privacy | [UK GDPR](uk_gdpr.md) |
| `ccpa` | privacy | [California CCPA/CPRA](ccpa.md) |
| `cert_in` | security | [CERT-In Directions 2022](cert_in.md) |
| `it_act_70` | security | [IT Act s.70 protected systems](it_act_70.md) |

The pages for each pack are **generated from the pack files**, so they always match what the platform does.

## What a pack contains

| Key | Meaning |
| --- | --- |
| `code`, `name`, `jurisdiction`, `regulator` | Identity |
| `kind` | `privacy` (has rights) or `security` (controls only) |
| `reviewed`, `sources` | When the pack was last checked, and against what |
| `lawful_bases`, `basis_note_required` | Legal bases purposes may use |
| `rights` | Request type to `{label, ref, deadline, extension, ack}` |
| `breach` | Duties: `{recipient, label, ref, due, condition}` |
| `notice_elements` | Checklist for privacy notices |
| `contacts`, `controls` | Security packs: required roles and recurring controls |
| `roll_to_working_day`, `pause_for_clarification`, `honours_gpc`, `log_retention_days`, `child_age` | Law-specific switches |

Durations are written as `{"days": 45}`, `{"months": 1}`, `{"business_days": 15}`, `{"hours": 72}`, `{"rule": "without_undue_delay"}` (no fixed clock), or `{"days": 15, "from": "principals_notified"}` (starts when another duty is done).

## How dates are counted

- **Months** end on the same date in the later month, or on its last day if there is none (31 March plus one month is 30 April).
- **Business days** skip Saturdays, Sundays and the holidays in `DPDP_HOLIDAYS_<CODE>`.
- With `roll_to_working_day`, a deadline that falls on a non-working day moves to the next working day (UK GDPR, following ICO guidance).
- An extension is counted from the original start: one month plus two months is three months from receipt.

## Changing a pack

Do not edit packs in place on a server. Put a file with the same `code` in the folder named by `DPDP_REGIME_DIR`; it replaces the built-in pack. Have counsel sign off the change, and keep the file in version control.

## Adding a law

1. Write `dpdp/regimes/<code>.json` with sources and a `reviewed` date.
2. If it needs a new kind of right, add the type to `REQUEST_TYPES` and its fulfilment in `rights.py`.
3. Add tests for its dates and duties (see `tests/test_regimes.py`).
4. Run `python scripts/gen_docs.py` to generate its page, and add it to `mkdocs.yml`.
