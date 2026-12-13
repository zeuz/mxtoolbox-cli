"""Default configuration: RBLs, timeouts, concurrency."""

from __future__ import annotations

from pathlib import Path

DEFAULT_RBLS: tuple[str, ...] = (
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
    "dnsbl.sorbs.net",
    "psbl.surriel.com",
    "dnsbl-1.uceprotect.net",
    "cbl.abuseat.org",
    "dnsbl.dronebl.org",
    "bl.mailspike.net",
    "spam.dnsbl.sorbs.net",
    "all.s5h.net",
    "ubl.unsubscore.com",
)

DIG_TIMEOUT_S = 3          # +time= per query
DIG_TRIES = 1              # +tries=
CMD_TIMEOUT_S = 10         # hard subprocess timeout for dig
SMTP_TIMEOUT_S = 5         # swaks --timeout
SMTP_CMD_TIMEOUT_S = 20    # hard subprocess timeout for swaks
CHECKDMARC_TIMEOUT_S = 5.0
MAX_WORKERS = 16


def load_rbls(path: str | Path | None = None) -> list[str]:
    """RBL list: file (one zone per line, # comments) or the defaults."""
    if path is None:
        return list(DEFAULT_RBLS)
    zones: list[str] = []
    for line in Path(path).read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            zones.append(line)
    return zones
