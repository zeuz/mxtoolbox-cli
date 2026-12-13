# MxToolbox CLI

CLI to audit a domain's DNS and email infrastructure, packaged in Docker.

It follows an "existing tool first" philosophy: Python only orchestrates and normalizes the output of
`checkdmarc`, `dig` and `swaks`. Every check returns a standardized Pydantic model, decoupled from
the CLI, so it can be reused in future phases (SSL/TLS, WHOIS, REST API).

> **Status:** Phase 1 (MVP). Automated tests: 156 `pytest` tests, no network required (see [Tests](#tests)).

## What it does

Running `audit <domain>` launches these checks in parallel. A failure in one never interrupts the others.

| Check | Tool | What it verifies |
|---|---|---|
| DNSSEC, SPF, DMARC, MTA-STS, BIMI | `checkdmarc` (Python API) | Validity and quality of the email authentication records |
| MX STARTTLS (checkdmarc) | `checkdmarc` | STARTTLS/TLS on each MX |
| DNS records | `dig` | `A`, `AAAA`, `NS` and `TXT` records (informational) |
| MX | `dig` | MX hosts with their IPs; detects MX without an address and Null MX |
| FCrDNS | `dig` | For each MX IP: IP → PTR → A/AAAA → does it resolve back to the original IP? |
| RBL | `dig` | MX IPv4 addresses against 12 blocklists, in parallel |
| SMTP `<host>` | `swaks` | Banner, EHLO capabilities and a real STARTTLS handshake, for each MX |
| DKIM (optional) | `dig` | With `--dkim-selector`: a `v=DKIM1` record with a public key `p=` |

### Statuses

Every check returns `name`, `status`, `summary`, `details` and `raw_output`.

- `PASS`: correct.
- `WARN`: works but could be improved (e.g. SPF `~all`, DMARC `p=none` or with warnings, no DNSSEC).
- `FAIL`: missing, invalid or insecure (e.g. IP listed on an RBL, no SPF, no STARTTLS, broken FCrDNS).
- `INFO`: informational data or an inconclusive check (tool missing, timeout, port 25 blocked).

The overall status is the worst of all checks; `INFO` does not worsen the result.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Overall status `PASS`, `WARN` or `INFO` |
| `1` | At least one check is `FAIL` |
| `2` | Invalid input (malformed domain, unreadable RBL file) |

### How RBL responses are interpreted

- `127.0.0.x` → **listed** (`FAIL`).
- `127.255.255.x` → the RBL **refused the query** (e.g. Spamhaus with public resolvers). This is not a listing; it is reported in the details.
- No answer (NXDOMAIN) → not listed.
- Timeout or `dig` error → query error; it does not count as listed either.
- Only IPv4 is queried; MX IPv6 addresses are skipped.

## Build

Requires Docker.

```bash
docker build -t mailaudit .
```

The image is based on `python:3.14-slim-trixie` and installs `dnsutils` (`dig`), `swaks` (with its Perl libraries for STARTTLS), `openssl` and `whois` (the last two reserved for Phase 2), plus the Python dependencies with pinned versions, without a `venv`. The CLI runs as an unprivileged user and `audit` is the `ENTRYPOINT`.

## Usage

```bash
# Audit with a terminal table
docker run --rm mailaudit audit example.com

# JSON output (stdout only; suitable for jq or pipelines)
docker run --rm mailaudit audit example.com --json

# Also validate a DKIM selector
docker run --rm mailaudit audit example.com --dkim-selector google

# Custom RBL list (one zone per line, # for comments)
docker run --rm -v "$PWD/rbls.txt:/rbls.txt:ro" mailaudit audit example.com --rbl-file /rbls.txt

# See every command executed and its output; the report comes at the end
docker run --rm mailaudit audit example.com -v

# With --json the trace goes to stderr and stdout stays pure JSON
docker run --rm mailaudit audit example.com -v --json 2>trace.txt > report.json

# Check the exit code
docker run --rm mailaudit audit example.com --json > report.json; echo $?
```

### Options

| Option | Description |
|---|---|
| `--json` | JSON output instead of a table |
| `--dkim-selector TEXT` | DKIM selector to validate |
| `--rbl-file PATH` | File with the RBL zones to use instead of the defaults |
| `--no-mx-tls` | Do not test STARTTLS via `checkdmarc` |
| `--no-smtp` | Skip the SMTP tests with `swaks` |
| `-v`, `--verbose` | Live trace (on stderr) of every command executed, with its output, exit code and duration; the normal report is shown at the end |

## Tests

The suite uses `pytest` and **never touches the network or runs `dig`/`swaks`/`checkdmarc` for real**:
DNS and SMTP output is mocked, so the tests are fast (about a second) and deterministic. The only real
subprocesses are harmless ones (`echo`, `sleep`, a missing binary) used to test the runner.

### Option 1: inside Docker (recommended)

Uses the same Python (3.14) as the image. Build it first (see [Build](#build)), then:

```bash
docker run --rm -u root -v "$PWD:/work:ro" -w /work --entrypoint sh mailaudit -c \
  'pip install -q --no-cache-dir --break-system-packages pytest==9.2.0 && python -m pytest -q -p no:cacheprovider'
```

- `-u root` is needed only to install `pytest` (the image runs as an unprivileged user and does not ship it).
- The project is mounted read-only, so the tests cannot modify your files.

### Option 2: locally with uv

Requires [uv](https://docs.astral.sh/uv/) and Python 3.11 or newer. It builds a throwaway environment and does not create a `.venv` in the project:

```bash
uv run --no-project --python 3.14 --with-editable . --with pytest==9.2.0 python -m pytest -q
```

### Option 3: locally with a virtual environment

```bash
python3.14 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

(The "no `venv`" rule applies only to the Docker image; for local development a venv is fine.)

### Running part of the suite

```bash
pytest tests/test_rbl.py                       # one file
pytest -k "fcrdns or dkim"                     # by keyword
pytest tests/test_rbl.py::test_classify_listed # a single test
pytest -x --ff -v                              # stop at first failure, failures first, verbose
```

With Docker, replace `python -m pytest -q -p no:cacheprovider` in Option 1 with the same arguments.

### What is covered

| File | Covers |
|---|---|
| `test_validation.py` | Domain validation (argument/shell injection, IDN, length limits), IPv4 reversal, safe names |
| `test_models.py` | Overall status (worst wins, `INFO` neutral), exit code, JSON shape |
| `test_runner.py` | `run_cmd` never raises (timeout, missing tool, non-zero exit), no shell, `--verbose` trace hook |
| `test_rbl.py` | `127.0.0.x` listed vs `127.255.255.x` refused vs empty vs timeout, IPv6 skipped, reversed-IP query names |
| `test_smtp.py` | `swaks` transcript parsing, STARTTLS pass/fail, port 25 blocked => `INFO`, missing `swaks` |
| `test_dns_records.py` | MX parsing (Null MX, ordering), FCrDNS forward confirmation, A/AAAA/NS/TXT |
| `test_dkim.py` | Valid / revoked (`p=` empty) / missing record, multi-chunk TXT, invalid selectors |
| `test_mail_auth.py` | Mapping of `checkdmarc` results (SPF `~all`/`+all`, DMARC `p=none`, MTA-STS, BIMI, STARTTLS) |
| `test_orchestrator.py` | Failure isolation (a crashing check becomes `INFO`), option forwarding, MX resolved once |
| `test_cli.py` | `--json` purity, exit codes `0`/`1`/`2`, option forwarding, `--verbose` ordering, RBL file parsing |

### Adding tests

- Mock at the module that *uses* the function (e.g. `monkeypatch.setattr("mailaudit.core.checks.rbl.dig_short", ...)`), because the checks import `dig_short` by name.
- The `fake_dig` fixture in `tests/conftest.py` builds a `dig_short` replacement from a `{(rtype, name): stdout}` table; unknown queries answer empty, like NXDOMAIN.
- Use `make_cmd(...)` from `tests/conftest.py` to build a `CmdResult` (`timed_out=True`, `not_found=True`, etc.).

### Not covered

These tests do not prove the real tools behave as mocked. After changing how a tool's output is parsed, also run a real audit (e.g. `docker run --rm mailaudit audit example.com -v`) and compare the trace with the fixtures.

## Known limitations

- **Outbound port 25:** many corporate networks and clouds block it. SMTP and STARTTLS checks then come out as `INFO` ("port 25 possibly blocked"), not `FAIL`.
- **Spamhaus and public resolvers:** they may refuse queries (see "How RBL responses are interpreted").
- **Default RBL list:** when tested with `127.0.0.2`, which by convention appears listed, four zones answered "clean" (`dnsbl.sorbs.net`, `spam.dnsbl.sorbs.net`, `cbl.abuseat.org`, `ubl.unsubscore.com`). They are probably not operational and give only apparent coverage. Review `src/mailaudit/config.py` or use `--rbl-file`.
- **DNSSEC:** the check does not distinguish "unsigned" from "signed but broken".

## Structure

```
src/mailaudit/
├── models.py          # Status, CheckResult, AuditReport (overall status and exit code)
├── config.py          # default RBLs, timeouts, concurrency
├── core/              # logic, no dependencies on the CLI
│   ├── runner.py      # run_cmd(): safe subprocess (no shell, with timeout, never raises) + trace hook
│   ├── validation.py  # domain validation and IPv4 reversal
│   ├── dig.py         # dig +short wrapper
│   ├── orchestrator.py# concurrent execution and failure isolation
│   └── checks/        # mail_auth, dns_records, rbl, smtp, dkim
└── cli/               # typer (main.py) and rich (render.py)
tests/                 # pytest suite (mocked, no network); see "Tests"
```

Phase 2 (SSL/TLS with `openssl`/`testssl.sh`, and WHOIS) will be added as new modules in `core/checks/`.

## Security

The domain is validated before anything runs (rejects spaces, a leading `-` and invalid labels; converts IDN to punycode). Subprocesses receive argument lists, never `shell=True`, and have explicit timeouts.
