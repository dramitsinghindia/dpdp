# Processors, inventory and discovery

Code: `dpdp/modules/registry.py`, `discovery.py`, `scripts/scan.py`.

![Data map: lineage from purpose to data asset to processor, and the generated RoPA](../assets/screenshots/console-data-map.png)
*Data map: lineage from purpose to data asset to processor, and the generated RoPA.*

![Processors, their contracts, risk and attestations](../assets/screenshots/console-processors.png)
*Processors, their contracts, risk and attestations.*

- **Processors** (`/v1/processors`): legal name, locations, linked subscriber for webhooks, a risk score, and DPA checks (`POST /v1/processors/{code}/dpas`) against the clauses a processor contract needs.
- **Attestations**: campaigns (`POST /v1/attestations/campaigns`) send each processor a single-use link to the vendor portal, where they answer and sign.
- **Systems and assets** (`/v1/inventory/systems`, `/v1/inventory/assets`): where each kind of data lives, which purposes use it and which processors it goes to. Rights and erasure requests use this map.
- **Lineage** (`GET /v1/inventory/lineage`) and a generated **record of processing** (`GET /v1/inventory/ropa`, CSV in the console).
- **Discovery**: classifiers for Aadhaar (with the Verhoeff check), PAN, GSTIN, Indian mobile numbers, UPI ids, IFSC, card numbers and more. `POST /v1/inventory/classify` tests values; `classify-text` finds and redacts personal data in free text, optionally with a spaCy model. `python scripts/scan.py --help` scans PostgreSQL, MongoDB, S3 or MinIO, CSV exports and JSON APIs, and posts findings for review (`/v1/inventory/scan-findings`).
