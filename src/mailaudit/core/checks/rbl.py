"""Blocklists (RBL) for the MX IPv4 addresses, via `dig +short <reversed_ip>.<zone>`."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from mailaudit import config
from mailaudit.core.checks.dns_records import MxLookup
from mailaudit.core.dig import dig_short, is_safe_name
from mailaudit.core.validation import reverse_ipv4
from mailaudit.models import CheckResult, Status


def classify(res_ok: bool, lines: list[str]) -> tuple[str, list[str]]:
    """Classify an RBL response.

    - 'error':   the query failed (timeout, dig missing...)
    - 'blocked': 127.255.255.x => the RBL refused the query (e.g. public resolver); NOT a listing
    - 'listed':  any other 127.x.x.x
    - 'clean':   no answer (NXDOMAIN)
    """
    if not res_ok:
        return "error", []
    answers = [ln for ln in lines if ln.startswith("127.")]
    if any(a.startswith("127.255.255.") for a in answers):
        return "blocked", answers
    if answers:
        return "listed", answers
    return "clean", []


def _query(ip: str, zone: str) -> dict:
    res, lines = dig_short(f"{reverse_ipv4(ip)}.{zone}", "A")
    state, answers = classify(res.ok, lines)
    return {"ip": ip, "zone": zone, "state": state, "answers": answers, "raw": res.raw}


def check_rbl(lookup: MxLookup, zones: list[str] | None = None) -> CheckResult:
    zones = [z for z in (zones or config.load_rbls()) if is_safe_name(z)]
    ips = sorted({ip for h in lookup.hosts for ip in h.ipv4})
    skipped_v6 = sorted({ip for h in lookup.hosts for ip in h.ipv6})
    if not ips:
        return CheckResult(name="RBL", status=Status.INFO, summary="No MX IPv4 addresses to query",
                           details={"skipped_ipv6": skipped_v6})
    pairs = [(ip, z) for ip in ips for z in zones]
    with ThreadPoolExecutor(max_workers=min(len(pairs), config.MAX_WORKERS)) as pool:
        results = list(pool.map(lambda p: _query(*p), pairs))

    listed = [r for r in results if r["state"] == "listed"]
    blocked = sorted({r["zone"] for r in results if r["state"] == "blocked"})
    errors = sorted({r["zone"] for r in results if r["state"] == "error"})
    details = {
        "ips": ips, "zones": zones, "skipped_ipv6": skipped_v6,
        "listed": [{"ip": r["ip"], "zone": r["zone"], "answers": r["answers"]} for r in listed],
        "blocked_zones": blocked, "error_zones": errors,
    }
    raw = "\n".join(r["raw"] for r in results)
    conclusive = [r for r in results if r["state"] in ("listed", "clean")]
    note = ""
    if blocked or errors:
        note = f" ({len(blocked)} RBL(s) refused the query, {len(errors)} with errors)"
    if listed:
        who = ", ".join(sorted({f"{r['ip']} on {r['zone']}" for r in listed}))
        return CheckResult(name="RBL", status=Status.FAIL, summary=f"Listed: {who}{note}",
                           details=details, raw_output=raw)
    if not conclusive:
        return CheckResult(name="RBL", status=Status.INFO,
                           summary="No RBL answered conclusively" + note,
                           details=details, raw_output=raw)
    return CheckResult(
        name="RBL", status=Status.PASS,
        summary=f"{len(ips)} IP(s) not listed on {len({r['zone'] for r in conclusive})}/{len(zones)} RBLs{note}",
        details=details, raw_output=raw)
