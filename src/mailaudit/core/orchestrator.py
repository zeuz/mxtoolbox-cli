"""Runs the checks concurrently; a failure in one never breaks the audit."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from mailaudit import config
from mailaudit.core.checks import dkim, dns_records, mail_auth, rbl, smtp
from mailaudit.core.validation import validate_domain
from mailaudit.models import AuditReport, CheckResult, Status

CheckFn = Callable[[], "list[CheckResult] | CheckResult"]


def _safe(label: str, fn: CheckFn) -> list[CheckResult]:
    try:
        res = fn()
    except Exception as exc:  # noqa: BLE001 - deliberate check isolation
        return [CheckResult(name=label, status=Status.INFO,
                            summary=f"The check failed unexpectedly: {type(exc).__name__}: {exc}")]
    return res if isinstance(res, list) else [res]


def _run_parallel(tasks: list[tuple[str, CheckFn]]) -> list[CheckResult]:
    with ThreadPoolExecutor(max_workers=min(len(tasks), config.MAX_WORKERS)) as pool:
        futures = [pool.submit(_safe, label, fn) for label, fn in tasks]
        return [c for f in futures for c in f.result()]


def run_audit(
    domain: str,
    *,
    dkim_selector: str | None = None,
    check_mx_tls: bool = True,
    rbl_zones: list[str] | None = None,
    run_smtp: bool = True,
) -> AuditReport:
    """Validate the domain (raises InvalidDomain) and run all the checks."""
    domain = validate_domain(domain)

    tasks: list[tuple[str, CheckFn]] = [
        ("Email auth (checkdmarc)", lambda: mail_auth.check_mail_auth(domain, check_mx_tls)),
        ("DNS records", lambda: dns_records.check_dns_records(domain)),
        ("MX checks", lambda: _mx_pipeline(domain, rbl_zones, run_smtp)),
    ]
    if dkim_selector:
        tasks.append(("DKIM", lambda: dkim.check_dkim(domain, dkim_selector)))
    return AuditReport(domain=domain, checks=_run_parallel(tasks))


def _mx_pipeline(domain: str, rbl_zones: list[str] | None, run_smtp: bool) -> list[CheckResult]:
    """Resolve MX once and fan out FCrDNS, RBL and SMTP in parallel."""
    lookup = dns_records.resolve_mx(domain)
    out = [dns_records.check_mx(domain, lookup)]
    tasks: list[tuple[str, CheckFn]] = [
        ("FCrDNS", lambda: dns_records.check_fcrdns(domain, lookup)),
        ("RBL", lambda: rbl.check_rbl(lookup, rbl_zones)),
    ]
    if run_smtp:
        tasks.append(("SMTP", lambda: smtp.check_smtp(domain, lookup)))
    return out + _run_parallel(tasks)
