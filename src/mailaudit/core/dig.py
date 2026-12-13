"""`dig +short` wrapper. Names must already be validated."""

from __future__ import annotations

import ipaddress
import re

from mailaudit import config
from mailaudit.core.runner import CmdResult, run_cmd

_HOSTNAME = re.compile(r"^(?!-)[A-Za-z0-9_.-]{1,253}$")


def is_safe_name(name: str) -> bool:
    """Name fit to pass to dig (no spaces, no leading '-')."""
    return bool(_HOSTNAME.match(name))


def dig_short(name: str, rtype: str) -> tuple[CmdResult, list[str]]:
    """`dig +short <rtype> <name>`. Returns (result, non-empty lines)."""
    if not is_safe_name(name):
        return CmdResult(("dig", rtype, name), None, error="unsafe name"), []
    res = run_cmd(
        [
            "dig", "+short", f"+time={config.DIG_TIMEOUT_S}", f"+tries={config.DIG_TRIES}",
            rtype, name,
        ],
        config.CMD_TIMEOUT_S,
    )
    return res, _lines(res)


def dig_ptr(ip: str) -> tuple[CmdResult, list[str]]:
    """`dig -x <ip> +short`; the IP is validated with `ipaddress`."""
    addr = str(ipaddress.ip_address(ip))
    res = run_cmd(
        ["dig", "-x", addr, "+short", f"+time={config.DIG_TIMEOUT_S}", f"+tries={config.DIG_TRIES}"],
        config.CMD_TIMEOUT_S,
    )
    return res, _lines(res)


def _lines(res: CmdResult) -> list[str]:
    if not res.ok:
        return []
    # dig prints notices like ';; ...' (e.g. timeouts) on stdout even with +short
    return [ln.strip() for ln in res.stdout.splitlines() if ln.strip() and not ln.startswith(";")]


def only_ips(lines: list[str], version: int) -> list[str]:
    """Keep only lines that are IPs of the given version (drops intermediate CNAMEs)."""
    out = []
    for ln in lines:
        try:
            if ipaddress.ip_address(ln).version == version:
                out.append(ln)
        except ValueError:
            continue
    return out
