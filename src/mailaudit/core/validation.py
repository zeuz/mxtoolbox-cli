"""Input validation before touching any subprocess."""

from __future__ import annotations

import ipaddress
import re

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class InvalidDomain(ValueError):
    pass


def validate_domain(value: str) -> str:
    """Return the normalized domain (ASCII/punycode, lowercase, no trailing dot).

    Rejects spaces, a leading hyphen (argument injection), invalid labels
    and single-label domains.
    """
    domain = (value or "").strip().rstrip(".").lower()
    if not domain or len(domain) > 253 or domain.startswith("-"):
        raise InvalidDomain(f"Invalid domain: {value!r}")
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidDomain(f"Invalid domain: {value!r}") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise InvalidDomain(f"Invalid domain: {value!r}")
    return ascii_domain


def reverse_ipv4(ip: str) -> str:
    """'1.2.3.4' -> '4.3.2.1' (for RBL queries). Raises ValueError if not IPv4."""
    addr = ipaddress.IPv4Address(ip)
    return ".".join(reversed(str(addr).split(".")))
