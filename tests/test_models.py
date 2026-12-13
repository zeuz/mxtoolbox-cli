import json

from mailaudit.models import AuditReport, CheckResult, Status


def chk(status: Status, name: str = "x") -> CheckResult:
    return CheckResult(name=name, status=status, summary="s")


def report(*statuses: Status) -> AuditReport:
    return AuditReport(domain="example.com", checks=[chk(s) for s in statuses])


def test_overall_is_worst_status():
    assert report(Status.PASS, Status.WARN, Status.FAIL).overall_status is Status.FAIL
    assert report(Status.PASS, Status.WARN).overall_status is Status.WARN
    assert report(Status.PASS, Status.PASS).overall_status is Status.PASS


def test_info_does_not_worsen_overall():
    assert report(Status.PASS, Status.INFO).overall_status is Status.PASS


def test_only_info_is_info():
    assert report(Status.INFO, Status.INFO).overall_status is Status.INFO


def test_no_checks_is_info():
    assert report().overall_status is Status.INFO


def test_warn_beats_info():
    assert report(Status.INFO, Status.WARN).overall_status is Status.WARN


def test_exit_code_only_fail_is_one():
    assert report(Status.FAIL).exit_code == 1
    assert report(Status.PASS, Status.FAIL, Status.INFO).exit_code == 1
    assert report(Status.WARN).exit_code == 0
    assert report(Status.INFO).exit_code == 0
    assert report().exit_code == 0


def test_json_contains_overall_status_and_defaults():
    data = json.loads(report(Status.WARN).model_dump_json())
    assert data["overall_status"] == "WARN"
    assert data["domain"] == "example.com"
    assert data["checks"][0]["details"] == {}
    assert data["checks"][0]["raw_output"] is None
