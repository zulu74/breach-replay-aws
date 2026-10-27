"""RFC 6238 time-based one-time passwords (stdlib only).

Needed because the applicant API's Cognito pool enforces MFA, so the harness has to
enrol a software token for its test user the same way a real person's phone app would.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time


def totp(secret_b32: str, for_time: float | None = None, digits: int = 6, step: int = 30) -> str:
    key = base64.b32decode(secret_b32.replace(" ", "").upper() + "=" * (-len(secret_b32.replace(" ", "")) % 8))
    counter = int((time.time() if for_time is None else for_time) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)
