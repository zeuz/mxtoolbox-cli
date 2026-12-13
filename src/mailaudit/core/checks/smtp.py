"""SMTP banner, EHLO capabilities and real STARTTLS via `swaks`."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from mailaudit import config
from mailaudit.core.checks.dns_records import MxLookup
from mailaudit.core.runner import CmdResult, run_cmd
from mailaudit.models import CheckResult, Status

_SERVER_LINE = re.compile(r"^<[-~*]\s{1,2}(\d{3})([ -])(.*)$")
_PORT25 = "port 25 possibly blocked from this environment"


def _swaks(host: str, domain: str, *extra: str) -> CmdResult:
    return run_cmd(
        ["swaks", "--to", f"test@{domain}", "--server", host,
         "--timeout", str(config.SMTP_TIMEOUT_S), *extra],
        config.SMTP_CMD_TIMEOUT_S,
    )


def parse_transcript(output: str) -> dict:
    """Extract the banner and EHLO capabilities from the swaks transcript."""
    banner = None
    caps: list[str] = []
    for line in output.splitlines():
        m = _SERVER_LINE.match(line.strip())
        if not m:
            continue
        code, _, text = m.groups()
        if code == "220" and banner is None:
            banner = text.strip()
        elif code == "250":
            caps.append(text.strip())
    # the first 250 line is the server greeting, not a capability
    greeting = caps[0] if caps else None
    return {"banner": banner, "ehlo_greeting": greeting, "capabilities": caps[1:],
            "starttls_advertised": any(c.upper().startswith("STARTTLS") for c in caps)}


def _connection_failed(res: CmdResult, info: dict) -> bool:
    text = res.stdout + res.stderr
    return res.timed_out or res.not_found or info["banner"] is None or "Error connecting" in text


def check_host(host: str, domain: str) -> CheckResult:
    name = f"SMTP {host}"
    ehlo = _swaks(host, domain, "--quit-after", "EHLO")
    if ehlo.not_found:
        return CheckResult(name=name, status=Status.INFO, summary="swaks is not installed",
                           raw_output=ehlo.raw)
    info = parse_transcript(ehlo.stdout)
    if _connection_failed(ehlo, info):
        return CheckResult(name=name, status=Status.INFO,
                           summary=f"Could not connect ({_PORT25})", details=info, raw_output=ehlo.raw)
    if not info["starttls_advertised"]:
        return CheckResult(name=name, status=Status.FAIL, summary="Server does not advertise STARTTLS",
                           details=info, raw_output=ehlo.raw)
    tls = _swaks(host, domain, "--tls", "--quit-after", "TLS")
    tls_text = tls.stdout + tls.stderr
    details = {**info, "tls_handshake": tls.ok}
    raw = ehlo.raw + "\n" + tls.raw
    if tls.ok and ("TLS started" in tls_text or "~> STARTTLS" in tls_text or "~>" in tls_text):
        return CheckResult(name=name, status=Status.PASS,
                           summary=f"Banner: {info['banner']} | STARTTLS OK", details=details, raw_output=raw)
    if tls.timed_out or "Error connecting" in tls_text:
        return CheckResult(name=name, status=Status.INFO,
                           summary=f"TLS handshake inconclusive ({_PORT25})", details=details, raw_output=raw)
    return CheckResult(name=name, status=Status.FAIL,
                       summary="STARTTLS advertised but the handshake failed", details=details, raw_output=raw)


def check_smtp(domain: str, lookup: MxLookup) -> list[CheckResult]:
    hosts = [h.hostname for h in lookup.hosts]
    if not hosts:
        return [CheckResult(name="SMTP", status=Status.INFO, summary="No MX servers to test")]
    with ThreadPoolExecutor(max_workers=min(len(hosts), config.MAX_WORKERS)) as pool:
        return list(pool.map(lambda h: check_host(h, domain), hosts))
