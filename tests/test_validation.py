import pytest

from mailaudit.core.dig import is_safe_name, only_ips
from mailaudit.core.validation import InvalidDomain, reverse_ipv4, validate_domain


@pytest.mark.parametrize("value, expected", [
    ("example.com", "example.com"),
    ("Example.COM.", "example.com"),          # lowercase + trailing dot removed
    ("  example.com  ", "example.com"),        # whitespace trimmed
    ("sub.mail.example.co.uk", "sub.mail.example.co.uk"),
    ("bücher.de", "xn--bcher-kva.de"),         # IDN -> punycode
])
def test_validate_domain_accepts_and_normalizes(value, expected):
    assert validate_domain(value) == expected


@pytest.mark.parametrize("value", [
    "",
    "   ",
    "-evil.com",            # leading hyphen => argument injection
    "--version.com",
    "a b.com",              # space
    "x;ls.com",             # shell metacharacter
    "$(id).com",
    "localhost",            # single label
    "a..com",               # empty label
    "-a.com",
    "a-.com",               # label ending in hyphen
    ("a" * 64) + ".com",    # label longer than 63
    ("a." * 130) + "com",   # total longer than 253
])
def test_validate_domain_rejects(value):
    with pytest.raises(InvalidDomain):
        validate_domain(value)


def test_validate_domain_rejects_none():
    with pytest.raises(InvalidDomain):
        validate_domain(None)  # type: ignore[arg-type]


def test_reverse_ipv4():
    assert reverse_ipv4("44.210.166.32") == "32.166.210.44"


@pytest.mark.parametrize("bad", ["2001:db8::1", "1.2.3", "a.b.c.d", "256.1.1.1", ""])
def test_reverse_ipv4_rejects_non_ipv4(bad):
    with pytest.raises(ValueError):
        reverse_ipv4(bad)


@pytest.mark.parametrize("name, ok", [
    ("example.com", True),
    ("_dmarc.example.com", True),
    ("-x.com", False),
    ("a b.com", False),
    ("x;y.com", False),
    ("", False),
])
def test_is_safe_name(name, ok):
    assert is_safe_name(name) is ok


def test_only_ips_filters_by_version_and_drops_cnames():
    lines = ["alias.example.com.", "1.2.3.4", "2001:db8::1", "not-an-ip"]
    assert only_ips(lines, 4) == ["1.2.3.4"]
    assert only_ips(lines, 6) == ["2001:db8::1"]
