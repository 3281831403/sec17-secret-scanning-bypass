"""Public acceptance tests for the secret scanning exercise (surface level)."""

from __future__ import annotations

import pytest

from secretscan import (
    STAGES,
    classify,
    collect,
    decode,
    emit,
    entropy,
    gate,
    profile,
    run_scan,
)

AWS = "AKIA" + "IOSFODNN7EXAMPLE"
import base64 as _b64
UNPADDED = _b64.b64encode(AWS.encode()).decode().rstrip("=")
HEX20 = "0123456789abcdef0123"
MEDIUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn"


def scan(files, allowlist=None):
    return run_scan({"files": files, "allowlist": list(allowlist or [])})


def test_profile_and_plain_key():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["rules"] == ["pem_key", "aws_akid", "hex_secret", "b64_secret"]
    assert front["token"] == {"min": 20, "max": 512}
    assert front["layers"] == 2 and front["entropy_min"] == 3.5

    out = scan([{"path": "app/settings.py", "text": 'KEY = "%s"' % AWS}])
    assert out["state"] == "blocked" and out["reason"] == "policy_violation"
    assert out["stages"] == list(STAGES)
    assert out["findings"][0]["rule"] == "aws_akid"
    assert out["findings"][0]["severity"] == "high"
    assert out["findings"][0]["line"] == 1


def test_base64_layer_is_unwrapped():
    out = scan([{"path": "ci/deploy.env", "text": "TOKEN=" + UNPADDED}])
    assert out["state"] == "blocked"
    assert out["findings"][0]["rule"] == "aws_akid"
    assert out["findings"][0]["layers"] == ["base64"]


def test_allowlist_marks_instead_of_dropping():
    out = scan(
        [{"path": "app/settings.py", "text": 'KEY = "%s"' % AWS}],
        [{"path": "app/", "rule": "aws_akid"}],
    )
    assert out["state"] == "clean" and out["reason"] == "all_suppressed"
    assert len(out["findings"]) == 1
    item = out["findings"][0]
    assert item["suppressed"] is True
    assert item["severity"] == "info"
    assert item["rule"] == "aws_akid"
    assert out["blocking"] == []


def test_invalid_allowlist_rolls_back():
    out = scan(
        [{"path": "lib/tool.py", "text": "M = " + MEDIUM}],
        [{"path": "lib", "rule": "*"}],
    )
    assert out["state"] == "rejected"
    assert out["stage"] == "gate" and out["reason"] == "invalid_allowlist"
    assert out["stages"] == list(STAGES[:4])
    assert out["findings"] == [] and out["audit"] == []


def test_findings_are_ordered_by_path():
    out = scan(
        [
            {"path": "zz/late.txt", "text": AWS},
            {"path": "aa/early.txt", "text": "note\n" + HEX20},
        ]
    )
    assert [item["path"] for item in out["findings"]] == ["aa/early.txt", "zz/late.txt"]
    assert [item["rule"] for item in out["findings"]] == ["hex_secret", "aws_akid"]