"""Guardian verification plugins (Rules 10 and 11).

Each verifier proves that the person giving consent for a child is an identifiable adult, and returns
only an evidence reference: identity documents and Aadhaar numbers are never stored.

* `digilocker`: OAuth 2.0 authorization-code flow with DigiLocker (MeriPehchaan). Configure from your
  DigiLocker partner onboarding: DPDP_DIGILOCKER_AUTHORIZE_URL, DPDP_DIGILOCKER_TOKEN_URL,
  DPDP_DIGILOCKER_USERINFO_URL, DPDP_DIGILOCKER_CLIENT_ID, DPDP_DIGILOCKER_CLIENT_SECRET,
  DPDP_DIGILOCKER_REDIRECT_URI. The date of birth is read from the user-details response
  (field name configurable with DPDP_DIGILOCKER_DOB_FIELD, default 'dob', format DDMMYYYY or ISO).
  Endpoint paths and field names must be confirmed against the partner API documentation you receive.
* `virtual_token`: a signed age token from an authorised entity (Rule 10(1)(b)(ii)), as a JWT whose
  issuer public key is configured with DPDP_AGE_TOKEN_ISSUER and DPDP_AGE_TOKEN_PUBLIC_KEY_PEM; it must
  carry `age_over_18: true` (or `dob`).
* `mock`: development only; refused when DPDP_ENV=production.
"""
from __future__ import annotations

import json
import os
import secrets
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import date, datetime


@dataclass
class Result:
    verified: bool
    adult: bool
    evidence_ref: str
    detail: str = ""


def _age(dob: date) -> int:
    t = date.today()
    return t.year - dob.year - ((t.month, t.day) < (dob.month, dob.day))


def _parse_dob(v: str) -> date:
    v = v.strip()
    for fmt in ("%d%m%Y", "%d-%m-%Y", "%d/%m/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(v, fmt).date()
        except ValueError:
            continue
    raise ValueError("unrecognised date of birth format")


class DigiLockerVerifier:
    method = "digilocker_token"

    def __init__(self, http=None):
        e = os.environ
        self.authorize_url = e.get("DPDP_DIGILOCKER_AUTHORIZE_URL", "")
        self.token_url = e.get("DPDP_DIGILOCKER_TOKEN_URL", "")
        self.userinfo_url = e.get("DPDP_DIGILOCKER_USERINFO_URL", "")
        self.client_id = e.get("DPDP_DIGILOCKER_CLIENT_ID", "")
        self.client_secret = e.get("DPDP_DIGILOCKER_CLIENT_SECRET", "")
        self.redirect_uri = e.get("DPDP_DIGILOCKER_REDIRECT_URI", "")
        self.dob_field = e.get("DPDP_DIGILOCKER_DOB_FIELD", "dob")
        self._http = http or self._urllib

    def configured(self) -> bool:
        return all([self.authorize_url, self.token_url, self.userinfo_url, self.client_id, self.redirect_uri])

    def start(self, state: str) -> str:
        q = urllib.parse.urlencode({"response_type": "code", "client_id": self.client_id,
                                    "redirect_uri": self.redirect_uri, "state": state})
        return f"{self.authorize_url}?{q}"

    @staticmethod
    def _urllib(method, url, data=None, headers=None):
        req = urllib.request.Request(url, method=method, headers=headers or {},
                                     data=urllib.parse.urlencode(data).encode() if data else None)
        with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 - configured DigiLocker endpoints
            return json.loads(r.read())

    def complete(self, params: dict) -> Result:
        if "code" not in params:
            return Result(False, False, "", "user declined or no code")
        tok = self._http("POST", self.token_url, {"grant_type": "authorization_code", "code": params["code"],
                                                  "client_id": self.client_id, "client_secret": self.client_secret,
                                                  "redirect_uri": self.redirect_uri},
                         {"Content-Type": "application/x-www-form-urlencoded"})
        info = self._http("GET", self.userinfo_url, None, {"Authorization": f"Bearer {tok['access_token']}"})
        dob = _parse_dob(str(info[self.dob_field]))
        ref = f"digilocker:{info.get('digilockerid') or info.get('sub') or secrets.token_hex(6)}"
        return Result(True, _age(dob) >= 18, ref)


class VirtualTokenVerifier:
    method = "virtual_token"

    def configured(self) -> bool:
        return bool(os.environ.get("DPDP_AGE_TOKEN_PUBLIC_KEY_PEM"))

    def start(self, state: str) -> str | None:
        return None  # the token is presented directly

    def complete(self, params: dict) -> Result:
        import jwt
        try:
            claims = jwt.decode(params["token"], os.environ["DPDP_AGE_TOKEN_PUBLIC_KEY_PEM"],
                                algorithms=["RS256", "ES256", "EdDSA"],
                                issuer=os.environ.get("DPDP_AGE_TOKEN_ISSUER"), options={"require": ["exp", "iss"]})
        except Exception as e:  # noqa: BLE001
            return Result(False, False, "", f"invalid token: {str(e)[:80]}")
        adult = claims.get("age_over_18") is True or ("dob" in claims and _age(_parse_dob(claims["dob"])) >= 18)
        return Result(True, adult, f"vtoken:{claims['iss']}:{claims.get('jti', claims.get('sub', ''))}")


class MockVerifier:
    method = "manual_review"

    def configured(self) -> bool:
        return os.environ.get("DPDP_ENV", "dev") != "production"

    def start(self, state: str) -> str:
        return f"/v1/portal/mock-verifier?state={state}"

    def complete(self, params: dict) -> Result:
        return Result(True, params.get("adult", "true") == "true", f"mock:{params.get('state', '')[:12]}")


def get(name: str):
    v = {"digilocker": DigiLockerVerifier, "virtual_token": VirtualTokenVerifier, "mock": MockVerifier}.get(name)
    if not v:
        return None
    inst = v()
    return inst if inst.configured() else None
