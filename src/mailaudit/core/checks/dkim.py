"""DKIM: validates a selector's TXT record."""

from __future__ import annotations

import re

from mailaudit.core.dig import dig_short
from mailaudit.models import CheckResult, Status

_SELECTOR = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$")


def _join_txt(line: str) -> str:
    """'"v=DKIM1; p=AB" "CD"' -> 'v=DKIM1; p=ABCD'."""
    chunks = re.findall(r'"([^"]*)"', line)
    return "".join(chunks) if chunks else line


def check_dkim(domain: str, selector: str) -> CheckResult:
    name = f"DKIM ({selector})"
    if not _SELECTOR.match(selector):
        return CheckResult(name=name, status=Status.INFO, summary=f"Invalid selector: {selector!r}")
    res, lines = dig_short(f"{selector}._domainkey.{domain}", "TXT")
    if not res.ok:
        return CheckResult(name=name, status=Status.INFO,
                           summary="Could not query DNS with dig", raw_output=res.raw)
    # dig follows CNAMEs and prints their targets without quotes: keep only the TXT lines.
    txts = [_join_txt(ln) for ln in lines if ln.startswith('"')]
    record = next((t for t in txts if "v=DKIM1" in t.replace(" ", "")), None)
    if record is None:
        return CheckResult(name=name, status=Status.FAIL,
                           summary="No DKIM record (v=DKIM1) for this selector",
                           details={"txt": txts}, raw_output=res.raw)
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip()] = v.strip().replace(" ", "")
    key = tags.get("p", "")
    if not key:
        return CheckResult(name=name, status=Status.FAIL,
                           summary="DKIM record without public key (empty p=: revoked key)",
                           details={"tags": tags}, raw_output=res.raw)
    return CheckResult(name=name, status=Status.PASS,
                       summary=f"Valid DKIM (k={tags.get('k', 'rsa')}, {len(key)}-character base64 key)",
                       details={"tags": tags}, raw_output=res.raw)
