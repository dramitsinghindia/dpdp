# Identity, children and guardians

DPDP Section 9, Rules 10 to 12. Code: `dpdp/modules/identity.py`, `verifiers.py`.

- **Tokenisation.** Your reference for a person (customer id, email, phone) is turned into a keyed hash for lookup and a random `principal_token` used everywhere else. Contact details are stored encrypted with the tenant's key and decrypted only to send a message.
- **Age gate.** A declared date of birth or an age token marks a person as a child (under 18). Children's consent needs a verified guardian, and tracking, profiling and targeted-ads purposes are refused.
- **Guardian verification.** A parent or lawful guardian proves identity and adulthood through DigiLocker, a virtual age token from a trusted issuer, or (outside production) a mock. The verification is recorded and linked to the child. `POST /v1/principals/guardian-verifications` records one made in your own flow.
- **Age of majority.** When a child turns 18, the worker emits `principal.reached_majority` and starts a grace period after which guardian-given consents lapse unless the person consents again.
- **Activity.** `POST /v1/principals/activity` tells the platform someone used the service, which resets inactivity clocks and cancels pending 48-hour erasures.
- **Erasure.** Erasing a person destroys their identifiers and field keys, so encrypted copies elsewhere become unreadable.
- **Quotas.** On SaaS plans, the operator can cap the number of principals per tenant.
