# src/policy.py
import re
from typing import Iterable, Optional

def _digits(s: str) -> str:
    return "".join(ch for ch in s if ch.isdigit())

def mask_card(raw: str) -> str:
    """
    Preserve only the last 4 digits, irrespective of separators.
    Example: "4111 1111 1111 2321" -> "CARD:[xxxx-REDACTED]-2321"
    """
    digits = _digits(raw)
    last4 = digits[-4:] if len(digits) >= 4 else digits
    return f"CARD:[xxxx-REDACTED]-{last4}"

def mask_email(raw: str) -> str:
    """
    Generic email mask keeping the domain unconditionally.
    alice@example.com -> [EMAIL]@example.com
    """
    m = re.match(r"(?is)^([^@]+)@(.+)$", (raw or "").strip())
    if not m:
        return "[EMAIL]"
    domain = m.group(2)
    return f"[EMAIL]@{domain}"

def mask_email_policy(
    raw: str,
    keep_domain: bool = True,
    allow_domains: Optional[Iterable[str]] = None,
) -> str:
    """
    Policy-aware email masking:
      - Always hides local part.
      - If keep_domain is True, keep domain only when allow_domains is empty or contains it.
      - Otherwise, drop domain (=> '[EMAIL]').
    """
    m = re.match(r"(?is)^([^@]+)@(.+)$", (raw or "").strip())
    if not m:
        return "[EMAIL]"
    domain = m.group(2).lower()
    if keep_domain:
        allow = set(a.lower() for a in (allow_domains or []))
        if not allow or domain in allow:
            return f"[EMAIL]@{m.group(2)}"
    return "[EMAIL]"
