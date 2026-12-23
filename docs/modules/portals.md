# Portals

Code: `dpdp/modules/portal.py`; UI in `web/src/portal`.

![The privacy portal: a Data Principal signs in with a one-time code](../assets/screenshots/portal-sign-in.png)
*The privacy portal: a Data Principal signs in with a one-time code.*

![After signing in: consents, uses allowed without consent, privacy choices and requests](../assets/screenshots/portal-choices.png)
*After signing in: consents, uses allowed without consent, privacy choices and requests.*

## Principal portal: `/ui/portal/<tenant>`

- **Sign in** with a one-time code by email or SMS. The response is the same whether or not an account exists (5 codes an hour, 5 attempts each). Sessions last 30 minutes.
- **See and change consent** for each purpose, withdraw everything at once, and see uses allowed by law without consent.
- **Make and follow requests** under the organisation's main law, with that law's names for the rights.
- **Privacy choices** (when CCPA is on): "Do not sell or share" and "Limit sensitive data". If the browser sends Global Privacy Control, the portal applies the opt-out and shows "Opt-out request honoured".
- **Guardians** verify themselves and consent for a child.
- **Languages**: English and Hindi, chosen from the browser or the language menu.

## Vendor portal: `/ui/vendor/<token>`

Processors open a single-use link from an attestation campaign, answer the questionnaire and submit. The link stops working after use.
