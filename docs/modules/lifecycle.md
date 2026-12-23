# Retention and erasure

DPDP Section 8(7), Rule 8 and the Third Schedule. Code: `dpdp/modules/lifecycle.py`.

![Retention policies, erasure cascades and legal holds](../assets/screenshots/console-retention-erasure.png)
*Retention policies, erasure cascades and legal holds.*

- **Retention policies** (`POST /v1/retention-policies`) set how long data for a purpose is kept after the last activity, with overrides where another law requires longer retention.
- **Inactivity sweep.** The worker finds people past the period and queues a **48-hour pre-erasure notice**. Any activity before it fires cancels the erasure.
- **Erasure cascade** (`POST /v1/erasure/cascade`, or triggered by withdrawal, a rights request or the sweep). One task per system and processor that holds the data, sent as `erasure.requested` events. Each system confirms with `POST /v1/erasure/receipts`. Dry runs show the plan without acting.
- **Legal holds** (`POST /v1/legal-holds`) restrict instead of erase while a hold applies, and the cascade resumes when it is released. A hold on a person (not tied to one system) also holds the erasure at every processor that keeps a copy, so nothing is deleted anywhere until the hold is released. The cascade shows `on_hold` meanwhile.
- **Erasure journal** (`GET /v1/erasure/journal`). An append-only record of every erasure, so you can erase again after restoring a backup. See [Operations](../operations.md#after-a-backup-restore).
