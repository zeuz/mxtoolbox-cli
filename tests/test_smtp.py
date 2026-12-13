from mailaudit.core.checks import smtp
from mailaudit.core.checks.dns_records import MxHost, MxLookup
from mailaudit.models import Status
from tests.conftest import make_cmd

EHLO_OK = """\
=== Trying mx.example.com:25...
=== Connected to mx.example.com.
<-  220 mx.example.com ESMTP Postfix
 -> EHLO tester
<-  250-mx.example.com
<-  250-PIPELINING
<-  250-SIZE 52428800
<-  250-STARTTLS
<-  250 8BITMIME
 -> QUIT
<-  221 Bye
=== Connection closed with remote host.
"""

EHLO_NO_STARTTLS = EHLO_OK.replace("<-  250-STARTTLS\n", "")

TLS_OK = """\
<-  220 mx.example.com ESMTP Postfix
 -> EHLO tester
<-  250-STARTTLS
 -> STARTTLS
<-  220 2.0.0 Ready to start TLS
=== TLS started with cipher TLSv1.3:TLS_AES_256_GCM_SHA384:256
"""


def test_parse_transcript_extracts_banner_and_capabilities():
    info = smtp.parse_transcript(EHLO_OK)
    assert info["banner"] == "mx.example.com ESMTP Postfix"
    assert info["ehlo_greeting"] == "mx.example.com"
    assert info["capabilities"] == ["PIPELINING", "SIZE 52428800", "STARTTLS", "8BITMIME"]
    assert info["starttls_advertised"] is True


def test_parse_transcript_without_starttls():
    assert smtp.parse_transcript(EHLO_NO_STARTTLS)["starttls_advertised"] is False


def test_parse_transcript_of_garbage_has_no_banner():
    info = smtp.parse_transcript("Error connecting to mx.example.com:25\n")
    assert info["banner"] is None
    assert info["capabilities"] == []
    assert info["starttls_advertised"] is False


def patch_swaks(monkeypatch, ehlo, tls=None):
    """Replace `_swaks`: first call is the EHLO probe, `--tls` calls get the TLS result."""
    calls: list[tuple[str, ...]] = []

    def fake(host, domain, *extra):
        calls.append(extra)
        return tls if "--tls" in extra else ehlo

    monkeypatch.setattr(smtp, "_swaks", fake)
    return calls


def test_host_ok_is_pass(monkeypatch):
    patch_swaks(monkeypatch, make_cmd(EHLO_OK), make_cmd(TLS_OK))
    res = smtp.check_host("mx.example.com", "example.com")
    assert res.status is Status.PASS
    assert "mx.example.com ESMTP Postfix" in res.summary
    assert res.details["tls_handshake"] is True


def test_host_without_starttls_is_fail_and_skips_tls_probe(monkeypatch):
    calls = patch_swaks(monkeypatch, make_cmd(EHLO_NO_STARTTLS))
    res = smtp.check_host("mx.example.com", "example.com")
    assert res.status is Status.FAIL
    assert "does not advertise STARTTLS" in res.summary
    assert calls == [("--quit-after", "EHLO")]


def test_connection_timeout_is_info_mentioning_port_25(monkeypatch):
    patch_swaks(monkeypatch, make_cmd(returncode=None, timed_out=True))
    res = smtp.check_host("mx.example.com", "example.com")
    assert res.status is Status.INFO
    assert "port 25" in res.summary


def test_connection_refused_is_info_not_fail(monkeypatch):
    refused = make_cmd("Error connecting to mx.example.com:25\n", returncode=2)
    patch_swaks(monkeypatch, refused)
    res = smtp.check_host("mx.example.com", "example.com")
    assert res.status is Status.INFO


def test_missing_swaks_is_info(monkeypatch):
    patch_swaks(monkeypatch, make_cmd(returncode=None, not_found=True))
    res = smtp.check_host("mx.example.com", "example.com")
    assert res.status is Status.INFO
    assert "not installed" in res.summary


def test_starttls_advertised_but_handshake_fails_is_fail(monkeypatch):
    failed_tls = make_cmd("<-  454 TLS not available\n", returncode=29)
    patch_swaks(monkeypatch, make_cmd(EHLO_OK), failed_tls)
    res = smtp.check_host("mx.example.com", "example.com")
    assert res.status is Status.FAIL
    assert "handshake failed" in res.summary


def test_tls_probe_timeout_is_info(monkeypatch):
    patch_swaks(monkeypatch, make_cmd(EHLO_OK), make_cmd(returncode=None, timed_out=True))
    res = smtp.check_host("mx.example.com", "example.com")
    assert res.status is Status.INFO


def test_check_smtp_without_mx_hosts_is_info():
    res = smtp.check_smtp("example.com", MxLookup([], False, make_cmd()))
    assert [r.status for r in res] == [Status.INFO]


def test_check_smtp_returns_one_result_per_mx(monkeypatch):
    patch_swaks(monkeypatch, make_cmd(EHLO_OK), make_cmd(TLS_OK))
    lookup = MxLookup([MxHost("mx1.example.com", 10), MxHost("mx2.example.com", 20)],
                      False, make_cmd())
    res = smtp.check_smtp("example.com", lookup)
    assert [r.name for r in res] == ["SMTP mx1.example.com", "SMTP mx2.example.com"]
    assert all(r.status is Status.PASS for r in res)
