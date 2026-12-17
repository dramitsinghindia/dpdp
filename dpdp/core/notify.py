"""Principal-facing messages.

Messages are rendered from localised templates and queued in notify.messages. A channel adapter
(SMTP, SMS gateway, in-app) drains the queue; in air-gapped mode the 'outbox_file' adapter writes
them to a directory for an approved relay. Contact details are decrypted only at send time.
"""
from __future__ import annotations

from psycopg import Cursor

from dpdp.core import crypto

# Template strings per locale. English is complete; other locales are loaded from
# translations/<locale>.json in production and fall back to English with a flag.
TEMPLATES: dict[str, dict[str, dict[str, str]]] = {
    "pre_erasure_48h": {
        "en-IN": {"subject": "Your data with {org} will be erased in 48 hours",
                  "body": "We have not seen activity on your account for {purpose}. Unless you log in or use the "
                          "service before {erase_at}, we will erase your personal data held for this purpose. "
                          "Questions: {dpo_email}."},
        "hi-IN": {"subject": "{org} के पास आपका डेटा 48 घंटों में मिटा दिया जाएगा",
                  "body": "{purpose} के लिए आपके खाते पर कोई गतिविधि नहीं दिखी है। यदि आप {erase_at} से पहले लॉग इन "
                          "नहीं करते हैं, तो इस उद्देश्य के लिए रखा गया आपका व्यक्तिगत डेटा मिटा दिया जाएगा। "
                          "संपर्क: {dpo_email}."},
    },
    "breach_principal": {
        "en-IN": {"subject": "Important: a personal data breach at {org}",
                  "body": "What happened: {description}. When: {when}. Likely consequences for you: {consequences}. "
                          "What we have done: {mitigation}. What you can do: {safety_steps}. "
                          "Contact: {dpo_email}."},
    },
    "dsar_ack": {
        "en-IN": {"subject": "We received your request {reference_no}",
                  "body": "Your {type} request was received on {received_at}. We will respond by {due_at}."},
    },
    "dsar_closed": {
        "en-IN": {"subject": "Your request {reference_no} is complete",
                  "body": "Outcome: {status}. {summary} If you are not satisfied you may complain to the "
                          "{regulator}."},
    },
    "dsar_extended": {
        "en-IN": {"subject": "We need more time for your request {reference_no}",
                  "body": "The law lets us extend the deadline for your request when it is complex or one of several. "
                          "Reason: {reason}. We will respond by {due_at}. If you are not satisfied you may complain to the "
                          "{regulator}."},
    },
    "dsar_awaiting_info": {
        "en-IN": {"subject": "We need something from you for request {reference_no}",
                  "body": "To deal with your request we need: {what}. The time limit is paused until we receive it."},
    },
    "opt_out_confirmed": {
        "en-IN": {"subject": "Your privacy choice is recorded",
                  "body": "We have recorded your request: {choice}. It takes effect now in our own systems; we will tell "
                          "the businesses we share data with by {comply_by}."},
    },
}


def render(template: str, locale: str, params: dict) -> tuple[dict, str]:
    variants = TEMPLATES[template]
    used = locale if locale in variants else "en-IN"
    t = variants[used]
    out: dict = {k: v.format(**params) for k, v in t.items()}
    out["fallback_locale"] = used != locale
    return out, used


def queue(cur: Cursor, tenant_id, *, principal_token: str | None, template: str, locale: str, params: dict,
          channel: str = "email", ref_type: str | None = None, ref_id=None) -> dict:
    rendered, used = render(template, locale, params)
    row = cur.execute("""INSERT INTO notify.messages (tenant_id, principal_token, template, locale, channel, rendered,
                                                      ref_type, ref_id)
                         VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING message_id""",
                      (tenant_id, principal_token, template, used, channel, crypto.canonical_json(rendered).decode(),
                       ref_type, ref_id)).fetchone()
    return {"message_id": row["message_id"], **rendered}
