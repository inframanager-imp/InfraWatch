"""Proof that no credential shape survives scrubbing.

Runs two ways:
  * pytest:         pytest backend/tests/test_logscrub.py
  * standalone:     python3 backend/tests/test_logscrub.py   (no pytest needed)

The module under test imports only `re`, so this has no app dependencies.
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.logscrub import scrub_line, scrub_lines  # noqa: E402

# A real-looking AKS ServiceAccount JWT (fabricated, three base64url segments).
_FAKE_JWT = (
    "eyJhbGciOiJSUzI1NiIsImtpZCI6IlVzMzFCT3lqZ0dMX3QxMmUzMlE3Z1FBIn0"
    ".eyJpc3MiOiJrdWJlcm5ldGVzL3NlcnZpY2VhY2NvdW50Iiwic3ViIjoiaW5mcmF3YXRjaCJ9"
    ".Xz0u5nhsIHCj5v8mwx88KsPBnTHCO2xhZIOXHqsNYYdIwvPJgDD057Pmcd"
)

# Each is (a log line containing a secret, the literal secret that must vanish).
SECRET_CASES = [
    (f"Bearer {_FAKE_JWT} accepted", _FAKE_JWT),
    (f'env SA_TOKEN="{_FAKE_JWT}"', _FAKE_JWT),
    ("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ("session key ASIAY2EXAMPLE1234567", "ASIAY2EXAMPLE1234567"),
    ("aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
     "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("DATABASE_URL=postgres://dbuser:s3cr3tP@ss@db.internal:5432/app",
     "s3cr3tP@ss"),
    ("Authorization: Bearer abc123def456ghi789xyz", "abc123def456ghi789xyz"),
    ('header {"x-api-key": "sk-ant-9f8e7d6c5b4a3210ffee"}', "sk-ant-9f8e7d6c5b4a3210ffee"),
    ("password: hunter2horse battery", "hunter2horse"),
    ("client_secret=Q~9aZ2x8Vb3n5m7k1j4h6g0f2d8s", "Q~9aZ2x8Vb3n5m7k1j4h6g0f2d8s"),
    ("api token 0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"),
    ("user admin@credahealth.com logged in", "admin@credahealth.com"),
]


def test_no_secret_survives():
    for line, secret in SECRET_CASES:
        out = scrub_line(line)
        assert secret not in out, f"LEAK: {secret!r} survived in {out!r}"
        assert "«redacted" in out, f"nothing redacted in {out!r}"


def test_private_key_block_removed():
    block = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Q\n"
        "-----END RSA PRIVATE KEY-----"
    )
    out = scrub_line(block)
    assert "MIIBOgIBAAJBAKj34" not in out
    assert "«redacted:private-key»" in out


def test_ordinary_lines_untouched():
    # Non-secret log text must pass through essentially unchanged.
    line = "2026-12-15 06:41:00 WARN  ra-engine  Request method 'GET' is not supported"
    assert scrub_line(line) == line


def test_dedup_and_cap():
    lines = ["same error"] * 5
    out = scrub_lines(lines)
    assert len(out) == 1
    assert "×5 repeated" in out[0]

    many = [f"line {i}" for i in range(4000)]
    capped = scrub_lines(many)
    assert len(capped) <= 1501  # cap + the "omitted" marker
    assert "earlier lines omitted" in capped[0]
    assert capped[-1] == "line 3999"  # tail kept


def test_blank_lines_dropped():
    assert scrub_lines(["", "  ", "real line"]) == ["real line"]


def _run_standalone() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for t in tests:
        try:
            t()
            print(f"  PASS  {t.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL  {t.__name__}: {e}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_run_standalone())
