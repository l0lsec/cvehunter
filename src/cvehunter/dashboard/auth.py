"""HTTP Basic authentication for the web dashboard.

The dashboard can launch full pipeline runs, which clone repositories, build
Docker images, execute LLM-generated exploit code, and spend API credit. Its
mutations go through server-side ``/dashboard/actions/*`` handlers, so they
deliberately bypass ``CVEHUNTER_API_KEY`` (which only guards ``/api/v1/*``) —
that means the dashboard needs a credential of its own.

Credential resolution order:

1. ``CVEHUNTER_DASHBOARD_PASSWORD``
2. ``CVEHUNTER_API_KEY`` (so a single secret can cover both surfaces)
3. a random password generated once per process and printed to the console

Auth is therefore always on. ``CVEHUNTER_DASHBOARD_AUTH=off`` disables it for
throwaway local use only; the server logs a warning when it is off.
"""

from __future__ import annotations

import base64
import binascii
import secrets

import structlog
from fastapi import HTTPException, Request, status

from cvehunter.config import settings

logger = structlog.get_logger(__name__)

_REALM = "CVEHunter dashboard"

#: Per-process fallback password (never persisted, never logged outside startup).
_generated_password = ""


def generated_password() -> str:
    """Return (creating if needed) the per-process fallback dashboard password."""
    global _generated_password
    if not _generated_password:
        _generated_password = secrets.token_urlsafe(15)
    return _generated_password


def effective_password() -> str | None:
    """Return the password to enforce, or ``None`` when auth is disabled."""
    if settings.dashboard_auth_disabled:
        return None
    if settings.dashboard_password:
        return settings.dashboard_password
    if settings.api_key:
        return settings.api_key
    return generated_password()


def auth_status() -> dict[str, object]:
    """Describe how the dashboard is protected, for startup logging."""
    if settings.dashboard_auth_disabled:
        return {"protected": False, "source": "disabled"}
    if settings.dashboard_password:
        return {"protected": True, "source": "CVEHUNTER_DASHBOARD_PASSWORD"}
    if settings.api_key:
        return {"protected": True, "source": "CVEHUNTER_API_KEY"}
    return {"protected": True, "source": "generated", "password": generated_password()}


def _decode_basic(header: str) -> tuple[bytes, bytes] | None:
    scheme, _, payload = header.partition(" ")
    if scheme.lower() != "basic" or not payload.strip():
        return None
    try:
        raw = base64.b64decode(payload.strip(), validate=True)
    except (binascii.Error, ValueError):
        return None
    user, sep, password = raw.partition(b":")
    if not sep:
        return None
    return user, password


async def require_dashboard_auth(request: Request) -> None:
    """FastAPI dependency: enforce Basic auth on every dashboard route."""
    expected = effective_password()
    if expected is None:  # auth explicitly disabled
        return

    creds = _decode_basic(request.headers.get("authorization", ""))
    expected_user = settings.dashboard_user.encode("utf-8")
    expected_pass = expected.encode("utf-8")

    user_ok = password_ok = False
    if creds is not None:
        # Both comparisons always run: no early exit on the username.
        user_ok = secrets.compare_digest(creds[0], expected_user)
        password_ok = secrets.compare_digest(creds[1], expected_pass)

    if user_ok and password_ok:
        return

    client = request.client.host if request.client else "unknown"
    logger.warning(
        "dashboard_auth_failed",
        client=client,
        path=request.url.path,
        had_credentials=creds is not None,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Dashboard authentication required",
        headers={"WWW-Authenticate": f'Basic realm="{_REALM}", charset="UTF-8"'},
    )
