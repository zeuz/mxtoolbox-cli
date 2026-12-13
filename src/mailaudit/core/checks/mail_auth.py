"""SPF, DMARC, BIMI, MTA-STS, DNSSEC and MX STARTTLS via the checkdmarc API.

Missing keys are tolerated: the exact schema depends on the checkdmarc version.
"""

from __future__ import annotations

import json
import time
from typing import Any

from mailaudit import config
from mailaudit.core.runner import trace_note
from mailaudit.models import CheckResult, Status


def _raw(obj: Any) -> str:
    return json.dumps(obj, default=str, indent=2)[:8000]


def run_checkdmarc(domain: str, check_mx_tls: bool = True) -> dict[str, Any]:
    import checkdmarc  # deferred import: faster startup and easier testing

    trace_note(
        f"checkdmarc.check_domains([{domain!r}], check_mx_tls={check_mx_tls}, "
        f"timeout={config.CHECKDMARC_TIMEOUT_S})   [Python API, no subprocess]"
    )
    start = time.monotonic()
    result = checkdmarc.check_domains(
        [domain], check_mx_tls=check_mx_tls, timeout=config.CHECKDMARC_TIMEOUT_S
    )
    data = result[0] if isinstance(result, list) else result
    trace_note(
        f"  checkdmarc finished in {time.monotonic() - start:.2f}s; keys: {', '.join(data)}"
    )
    return data


def check_mail_auth(domain: str, check_mx_tls: bool = True) -> list[CheckResult]:
    return map_results(run_checkdmarc(domain, check_mx_tls), check_mx_tls)


def map_results(data: dict[str, Any], check_mx_tls: bool = True) -> list[CheckResult]:
    out = [
        _dnssec(data),
        _spf(data.get("spf") or {}),
        _dmarc(data.get("dmarc") or {}),
        _mta_sts(data.get("mta_sts") or {}),
    ]
    if "bimi" in data:
        out.append(_bimi(data.get("bimi") or {}))
    if check_mx_tls:
        out.append(_mx_tls(data.get("mx") or {}))
    return out


def _dnssec(data: dict[str, Any]) -> CheckResult:
    if data.get("dnssec") is True:
        return CheckResult(name="DNSSEC", status=Status.PASS, summary="Zone signed and validated",
                           raw_output=_raw({"dnssec": True}))
    return CheckResult(name="DNSSEC", status=Status.WARN,
                       summary="DNSSEC not enabled or not valid", raw_output=_raw({"dnssec": data.get("dnssec")}))


def _spf(spf: dict[str, Any]) -> CheckResult:
    raw = _raw(spf)
    if spf.get("error") or not spf.get("record"):
        return CheckResult(name="SPF", status=Status.FAIL,
                           summary=str(spf.get("error") or "No SPF record"), raw_output=raw)
    warnings = list(spf.get("warnings") or [])
    qualifier = (spf.get("parsed") or {}).get("all")
    details = {"record": spf.get("record"), "dns_lookups": spf.get("dns_lookups"), "warnings": warnings}
    if qualifier == "pass":
        return CheckResult(name="SPF", status=Status.FAIL, summary="SPF ends in +all: allows anyone",
                           details=details, raw_output=raw)
    if qualifier in ("softfail", "neutral"):
        label = "~all" if qualifier == "softfail" else "?all"
        return CheckResult(name="SPF", status=Status.WARN,
                           summary=f"SPF valid but ends in {label}; -all is recommended",
                           details=details, raw_output=raw)
    if warnings:
        return CheckResult(name="SPF", status=Status.WARN, summary=f"SPF valid with warnings: {warnings[0]}",
                           details=details, raw_output=raw)
    return CheckResult(name="SPF", status=Status.PASS, summary="Valid SPF", details=details, raw_output=raw)


def _dmarc(dmarc: dict[str, Any]) -> CheckResult:
    raw = _raw(dmarc)
    if dmarc.get("error") or not dmarc.get("record"):
        return CheckResult(name="DMARC", status=Status.FAIL,
                           summary=str(dmarc.get("error") or "No DMARC record"), raw_output=raw)
    tags = dmarc.get("tags") or {}
    policy = (tags.get("p") or {}).get("value")
    warnings = list(dmarc.get("warnings") or [])
    details = {"record": dmarc.get("record"), "policy": policy, "warnings": warnings}
    if policy == "none":
        return CheckResult(name="DMARC", status=Status.WARN,
                           summary="DMARC in monitoring mode (p=none)", details=details, raw_output=raw)
    if warnings:
        return CheckResult(name="DMARC", status=Status.WARN,
                           summary=f"DMARC p={policy} with warnings: {warnings[0]}", details=details, raw_output=raw)
    return CheckResult(name="DMARC", status=Status.PASS, summary=f"Valid DMARC (p={policy})",
                       details=details, raw_output=raw)


def _mta_sts(m: dict[str, Any]) -> CheckResult:
    raw = _raw(m)
    if m.get("valid") is True:
        return CheckResult(name="MTA-STS", status=Status.PASS, summary="Valid MTA-STS",
                           details={"policy": m.get("policy")}, raw_output=raw)
    if m.get("record") or m.get("policy"):
        return CheckResult(name="MTA-STS", status=Status.FAIL,
                           summary=f"MTA-STS present but invalid: {m.get('error', 'see details')}",
                           raw_output=raw)
    return CheckResult(name="MTA-STS", status=Status.INFO, summary="MTA-STS not configured", raw_output=raw)


def _bimi(b: dict[str, Any]) -> CheckResult:
    raw = _raw(b)
    if b.get("valid") is True:
        return CheckResult(name="BIMI", status=Status.PASS, summary="Valid BIMI", raw_output=raw)
    if b.get("record"):
        return CheckResult(name="BIMI", status=Status.WARN,
                           summary=f"BIMI present but invalid: {b.get('error', 'see details')}", raw_output=raw)
    return CheckResult(name="BIMI", status=Status.INFO, summary="BIMI not configured", raw_output=raw)


def _mx_tls(mx: dict[str, Any]) -> CheckResult:
    hosts = mx.get("hosts") or []
    raw = _raw(mx)
    if not hosts:
        return CheckResult(name="MX STARTTLS (checkdmarc)", status=Status.INFO,
                           summary="No MX hosts to test", raw_output=raw)
    errored = [h.get("hostname") for h in hosts if h.get("error") or h.get("starttls") is None]
    failed = [h.get("hostname") for h in hosts
              if h.get("starttls") is False and not h.get("error")]
    details = {"hosts": [{"hostname": h.get("hostname"), "starttls": h.get("starttls"),
                          "tls": h.get("tls"), "error": h.get("error")} for h in hosts]}
    if failed:
        return CheckResult(name="MX STARTTLS (checkdmarc)", status=Status.FAIL,
                           summary=f"No STARTTLS on: {', '.join(map(str, failed))}", details=details, raw_output=raw)
    if errored:
        return CheckResult(name="MX STARTTLS (checkdmarc)", status=Status.INFO,
                           summary="Inconclusive (port 25 possibly blocked from this environment)",
                           details=details, raw_output=raw)
    return CheckResult(name="MX STARTTLS (checkdmarc)", status=Status.PASS,
                       summary="All MX hosts support STARTTLS", details=details, raw_output=raw)
