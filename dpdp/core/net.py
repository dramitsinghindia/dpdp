"""Outbound HTTP used by webhooks, gateways and connectors.

Only http/https URLs are allowed (no file:, ftp: or custom schemes), redirects are never followed (a redirect could
otherwise move a request past the egress allowlist), and when DPDP_ALLOWED_EGRESS_HOSTS is set, requests that the
platform makes on a tenant's behalf (webhooks) must go to one of those hosts.
"""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from dpdp.config import settings
from dpdp.core.errors import Problem


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: PLR0913
        raise urllib.error.HTTPError(req.full_url, code, f"redirect to {newurl} refused", headers, fp)


def host_of(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def check_url(url: str, *, enforce_allowlist: bool = False, require_https: bool | None = None) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise Problem(422, "bad_url", "only absolute http(s) URLs are allowed")
    if require_https is None:
        require_https = settings().env == "production"
    if require_https and parts.scheme != "https":
        raise Problem(422, "https_required")
    allowed = settings().allowed_egress_hosts
    if enforce_allowlist and allowed and parts.hostname.lower() not in {h.lower() for h in allowed}:
        raise Problem(422, "egress_not_allowed", f"{parts.hostname} is not in DPDP_ALLOWED_EGRESS_HOSTS")


def request(url: str, *, method: str = "GET", data: bytes | None = None, headers: dict | None = None,
            timeout: float = 10, context: ssl.SSLContext | None = None, enforce_allowlist: bool = False,
            require_https: bool | None = False):
    """Open a URL after the checks above. Returns the response; use it as a context manager."""
    check_url(url, enforce_allowlist=enforce_allowlist, require_https=require_https)
    handlers: list = [_NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})  # noqa: S310 - scheme checked
    return opener.open(req, timeout=timeout)
