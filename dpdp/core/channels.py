"""Notification channel adapters and the queue drainer.

Configure with environment variables (all optional; unconfigured channels fall back to the file outbox
so nothing is silently dropped):

  SMTP:  DPDP_SMTP_HOST, DPDP_SMTP_PORT (587), DPDP_SMTP_USER, DPDP_SMTP_PASSWORD, DPDP_SMTP_FROM,
         DPDP_SMTP_STARTTLS (true)
  SMS:   DPDP_SMS_URL (HTTPS endpoint of your DLT-registered gateway), DPDP_SMS_AUTH_HEADER (e.g. 'authkey: xxx'),
         DPDP_SMS_SENDER_ID, DPDP_SMS_BODY_TEMPLATE (JSON with {to}, {text}, {sender}, {template_id} placeholders),
         DPDP_SMS_DLT_TEMPLATES (JSON map template_name -> DLT template id)
  File:  DPDP_OUTBOX_DIR (air-gapped: an approved relay picks files up)
"""
from __future__ import annotations

import json
import os
import smtplib
import ssl
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Protocol

MAX_ATTEMPTS = 8


class Channel(Protocol):
    def send(self, to: str, subject: str, body: str, template: str, locale: str) -> str: ...


class SmtpChannel:
    def __init__(self):
        self.host = os.environ["DPDP_SMTP_HOST"]
        self.port = int(os.environ.get("DPDP_SMTP_PORT", "587"))
        self.user, self.password = os.environ.get("DPDP_SMTP_USER"), os.environ.get("DPDP_SMTP_PASSWORD")
        self.sender = os.environ.get("DPDP_SMTP_FROM", "privacy@localhost")
        self.starttls = os.environ.get("DPDP_SMTP_STARTTLS", "true").lower() == "true"

    def send(self, to, subject, body, template, locale) -> str:
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.sender, to, subject
        msg["Content-Language"] = locale
        msg.set_content(body, charset="utf-8")
        with smtplib.SMTP(self.host, self.port, timeout=15) as s:
            if self.starttls:
                s.starttls(context=ssl.create_default_context())
            if self.user:
                s.login(self.user, self.password or "")
            s.send_message(msg)
        return msg.get("Message-ID") or "smtp:accepted"


class HttpSmsChannel:
    """Generic HTTPS SMS gateway. Indian SMS needs DLT registration: map each template to its DLT id."""

    def __init__(self):
        self.url = os.environ["DPDP_SMS_URL"]
        hdr = os.environ.get("DPDP_SMS_AUTH_HEADER", "")
        self.headers = {"Content-Type": "application/json"}
        if ":" in hdr:
            k, v = hdr.split(":", 1)
            self.headers[k.strip()] = v.strip()
        self.sender = os.environ.get("DPDP_SMS_SENDER_ID", "PRIVCY")
        self.body_tpl = os.environ.get("DPDP_SMS_BODY_TEMPLATE",
                                       '{"to": "{to}", "sender": "{sender}", "text": "{text}", "template_id": "{template_id}"}')
        self.dlt = json.loads(os.environ.get("DPDP_SMS_DLT_TEMPLATES", "{}"))

    def send(self, to, subject, body, template, locale) -> str:
        text = body if len(body) <= 640 else body[:637] + "..."
        payload = self.body_tpl
        for k, v in {"to": to, "sender": self.sender, "text": json.dumps(text)[1:-1],
                     "template_id": self.dlt.get(template, "")}.items():
            payload = payload.replace("{" + k + "}", v)
        req = urllib.request.Request(self.url, data=payload.encode(), method="POST", headers=self.headers)
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 - operator-configured gateway
            return f"sms:{r.status}:{r.read(200).decode(errors='replace')}"


class FileOutboxChannel:
    def __init__(self, kind: str):
        self.dir = Path(os.environ.get("DPDP_OUTBOX_DIR", "/tmp/dpdp-outbox"))
        self.kind = kind

    def send(self, to, subject, body, template, locale) -> str:
        self.dir.mkdir(parents=True, exist_ok=True)
        name = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%S%f}-{self.kind}-{template}.json"
        (self.dir / name).write_text(json.dumps({"channel": self.kind, "to": to, "subject": subject, "body": body,
                                                 "template": template, "locale": locale}, ensure_ascii=False))
        return f"file:{name}"


def channel_for(kind: str) -> Channel:
    if kind == "email" and os.environ.get("DPDP_SMTP_HOST"):
        return SmtpChannel()
    if kind == "sms" and os.environ.get("DPDP_SMS_URL"):
        return HttpSmsChannel()
    return FileOutboxChannel(kind)


_override: dict[str, Channel] = {}


def set_channel(kind: str, ch: Channel | None) -> None:
    """Tests and embedders can inject a channel."""
    if ch is None:
        _override.pop(kind, None)
    else:
        _override[kind] = ch


def get(kind: str) -> Channel:
    return _override.get(kind) or channel_for(kind)


def send_now(kind: str, to: str, subject: str, body: str, template: str, locale: str) -> str:
    return get(kind).send(to, subject, body, template, locale)


def drain(cur, tenant_id, now: datetime | None = None, limit: int = 200) -> dict:
    """Deliver queued principal messages. Contact details are decrypted only here."""
    from dpdp.modules import identity
    now = now or datetime.now(timezone.utc)
    sent = failed = skipped = 0
    rows = cur.execute("""SELECT * FROM notify.messages WHERE tenant_id=%s AND status IN ('queued','failed')
                          AND next_attempt_at <= %s ORDER BY created_at LIMIT %s FOR UPDATE SKIP LOCKED""",
                       (tenant_id, now, limit)).fetchall()
    for m in rows:
        if m["channel"] == "in_app":
            cur.execute("UPDATE notify.messages SET status='sent', sent_at=now() WHERE message_id=%s", (m["message_id"],))
            sent += 1
            continue
        p = identity.by_token(cur, tenant_id, m["principal_token"]) if m["principal_token"] else None
        contact = identity.contact_of(tenant_id, p) if p and not p["erased_at"] else {}
        to = contact.get("email") if m["channel"] == "email" else contact.get("mobile")
        if not to:
            cur.execute("UPDATE notify.messages SET status='skipped', error='no contact on file' WHERE message_id=%s",
                        (m["message_id"],))
            skipped += 1
            continue
        r = m["rendered"]
        try:
            ref = send_now(m["channel"], to, r.get("subject", ""), r.get("body", ""), m["template"], m["locale"])
            cur.execute("UPDATE notify.messages SET status='sent', sent_at=now(), provider_ref=%s, attempts=attempts+1 "
                        "WHERE message_id=%s", (ref[:200], m["message_id"]))
            sent += 1
        except Exception as e:  # noqa: BLE001
            attempts = m["attempts"] + 1
            cur.execute("""UPDATE notify.messages SET status=%s, attempts=%s, error=%s, next_attempt_at=%s
                           WHERE message_id=%s""",
                        ("dead" if attempts >= MAX_ATTEMPTS else "failed", attempts, str(e)[:300],
                         now + timedelta(minutes=2 ** attempts), m["message_id"]))
            failed += 1
    return {"messages_sent": sent, "messages_failed": failed, "messages_skipped": skipped}
