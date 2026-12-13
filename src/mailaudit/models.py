"""Standardized models. No dependencies on the CLI layer."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, computed_field


class Status(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    FAIL = "FAIL"
    INFO = "INFO"


# INFO is neutral: it does not worsen the overall status.
_SEVERITY = {Status.PASS: 0, Status.INFO: 0, Status.WARN: 1, Status.FAIL: 2}


class CheckResult(BaseModel):
    name: str
    status: Status
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    raw_output: str | None = None


class AuditReport(BaseModel):
    domain: str
    checks: list[CheckResult] = Field(default_factory=list)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def overall_status(self) -> Status:
        """Worst status among the checks; INFO does not count. No checks => INFO."""
        if not self.checks:
            return Status.INFO
        worst = max(self.checks, key=lambda c: _SEVERITY[c.status])
        if _SEVERITY[worst.status] == 0:
            return Status.PASS if any(c.status is Status.PASS for c in self.checks) else Status.INFO
        return worst.status

    @property
    def exit_code(self) -> int:
        """0 = PASS/WARN/INFO, 1 = any FAIL. (2 = usage error, decided by the CLI)."""
        return 1 if self.overall_status is Status.FAIL else 0
