"""Complementary DNS records, MX and FCrDNS via `dig`."""

from __future__ import annotations

from dataclasses import dataclass, field

from mailaudit.core.dig import dig_ptr, dig_short, is_safe_name, only_ips
from mailaudit.core.runner import CmdResult
from mailaudit.models import CheckResult, Status


@dataclass
class MxHost:
    hostname: str
    preference: int
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)


@dataclass
class MxLookup:
    hosts: list[MxHost]
    null_mx: bool
    cmd: CmdResult


def resolve_mx(domain: str) -> MxLookup:
    """The domain's MX hosts with their IPs (A/AAAA). Reused by RBL and SMTP."""
    res, lines = dig_short(domain, "MX")
    hosts: list[MxHost] = []
    null_mx = False
    for ln in lines:
        parts = ln.split()
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        pref, name = int(parts[0]), parts[1].rstrip(".").lower()
        if name == "":  # "0 ." => null MX (RFC 7505)
            null_mx = True
            continue
        if not is_safe_name(name):
            continue
        host = MxHost(name, pref)
        host.ipv4 = only_ips(dig_short(name, "A")[1], 4)
        host.ipv6 = only_ips(dig_short(name, "AAAA")[1], 6)
        hosts.append(host)
    hosts.sort(key=lambda h: h.preference)
    return MxLookup(hosts, null_mx, res)


def check_dns_records(domain: str) -> CheckResult:
    """The domain's A, AAAA, NS and TXT records (informational)."""
    details: dict[str, list[str]] = {}
    raws: list[str] = []
    failures = 0
    for rtype in ("A", "AAAA", "NS", "TXT"):
        res, lines = dig_short(domain, rtype)
        raws.append(res.raw)
        if not res.ok:
            failures += 1
        if rtype == "A":
            lines = only_ips(lines, 4)
        elif rtype == "AAAA":
            lines = only_ips(lines, 6)
        details[rtype] = lines
    if failures == 4:
        return CheckResult(
            name="DNS records", status=Status.INFO,
            summary="Could not query DNS with dig (tool missing or timeout)",
            details=details, raw_output="\n".join(raws),
        )
    summary = ", ".join(f"{k}: {len(v)}" for k, v in details.items())
    return CheckResult(
        name="DNS records", status=Status.INFO, summary=summary,
        details=details, raw_output="\n".join(raws),
    )


def check_mx(domain: str, lookup: MxLookup | None = None) -> CheckResult:
    lookup = lookup or resolve_mx(domain)
    hosts = [
        {"hostname": h.hostname, "preference": h.preference, "ipv4": h.ipv4, "ipv6": h.ipv6}
        for h in lookup.hosts
    ]
    if lookup.null_mx and not hosts:
        return CheckResult(
            name="MX", status=Status.INFO, summary="Null MX (the domain declares it does not receive mail)",
            details={"hosts": []}, raw_output=lookup.cmd.raw,
        )
    if not hosts:
        status = Status.INFO if not lookup.cmd.ok else Status.WARN
        msg = "Could not query MX" if not lookup.cmd.ok else "No MX records: cannot receive mail"
        return CheckResult(name="MX", status=status, summary=msg, details={"hosts": []},
                           raw_output=lookup.cmd.raw)
    no_ip = [h["hostname"] for h in hosts if not h["ipv4"] and not h["ipv6"]]
    if no_ip:
        return CheckResult(
            name="MX", status=Status.FAIL,
            summary=f"MX without A/AAAA address: {', '.join(no_ip)}",
            details={"hosts": hosts}, raw_output=lookup.cmd.raw,
        )
    return CheckResult(
        name="MX", status=Status.PASS, summary=f"{len(hosts)} MX server(s) resolve",
        details={"hosts": hosts}, raw_output=lookup.cmd.raw,
    )


def check_fcrdns(domain: str, lookup: MxLookup | None = None) -> CheckResult:
    """FCrDNS for each MX IP: IP -> PTR -> A/AAAA -> must include the original IP."""
    lookup = lookup or resolve_mx(domain)
    entries: list[dict] = []
    raws: list[str] = []
    for host in lookup.hosts:
        for ip, rtype in [(i, "A") for i in host.ipv4] + [(i, "AAAA") for i in host.ipv6]:
            res, ptrs = dig_ptr(ip)
            raws.append(res.raw)
            ptr_names = [p.rstrip(".").lower() for p in ptrs if is_safe_name(p.rstrip("."))]
            confirmed = False
            for ptr in ptr_names:
                fres, flines = dig_short(ptr, rtype)
                raws.append(fres.raw)
                if ip in only_ips(flines, 4 if rtype == "A" else 6):
                    confirmed = True
                    break
            entries.append({
                "mx": host.hostname, "ip": ip, "ptr": ptr_names,
                "forward_confirmed": confirmed,
                "ptr_matches_mx": host.hostname in ptr_names,
                "dig_ok": res.ok,
            })
    raw = "\n".join(raws)
    if not entries:
        return CheckResult(name="FCrDNS", status=Status.INFO,
                           summary="No MX IPs to verify", details={"entries": []}, raw_output=raw)
    if all(not e["dig_ok"] for e in entries):
        return CheckResult(name="FCrDNS", status=Status.INFO,
                           summary="Could not query reverse DNS", details={"entries": entries},
                           raw_output=raw)
    bad = [e for e in entries if not e["forward_confirmed"]]
    if bad:
        return CheckResult(
            name="FCrDNS", status=Status.FAIL,
            summary=f"{len(bad)}/{len(entries)} MX IP(s) without valid FCrDNS: "
                    + ", ".join(e["ip"] for e in bad),
            details={"entries": entries}, raw_output=raw,
        )
    return CheckResult(name="FCrDNS", status=Status.PASS,
                       summary=f"FCrDNS correct on {len(entries)} MX IP(s)",
                       details={"entries": entries}, raw_output=raw)
