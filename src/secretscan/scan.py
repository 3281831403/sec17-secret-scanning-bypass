"""Repository secret scanning: unwrap encodings, classify rules, gate the push."""

from __future__ import annotations

import base64
import hashlib
import math
import re

ERROR = "secret scan rejected"
STAGES = ("collect", "decode", "classify", "gate", "emit")
MIN_TOKEN = 20
MAX_TOKEN = 512
MAX_LAYERS = 2
MAX_FILES = 32
MAX_FILE_CHARS = 20000
MAX_CANDIDATES = 64
ENTROPY_MIN = 3.5
ALLOW_SUFFIX = "/"

PEM = re.compile(r"^-----BEGIN [A-Z ]*PRIVATE KEY-----$")
AKID = re.compile(r"^AKIA[0-9A-Z]{16}$")
HEX_SECRET = re.compile(r"^[0-9a-f]{20,64}$")
B64_SECRET = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
PRINTABLE = re.compile(r"^[\x20-\x7e]+$")
TOKEN = re.compile(r"[A-Za-z0-9+/_-]{20,}")
HEX_CHARS = re.compile(r"[0-9a-f]+")

RULES = ("pem_key", "aws_akid", "hex_secret", "b64_secret")
SEVERITY = {
    "pem_key": "high",
    "aws_akid": "high",
    "hex_secret": "high",
    "b64_secret": "medium",
}
ENTROPIC = ("hex_secret", "b64_secret")
BUNDLE_KEYS = ("files", "allowlist")
FILE_KEYS = ("path", "text")
ALLOW_KEYS = ("path", "rule")


def _fail():
    raise ValueError(ERROR)


def _printable(data):
    try:
        text = data.decode("ascii")
    except (UnicodeDecodeError, ValueError):
        return None
    return text if PRINTABLE.match(text) is not None else None


def entropy(text):
    """Shannon entropy of the token, in bits per character."""
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = len(text)
    acc = 0.0
    for count in counts.values():
        share = count / total
        acc -= share * math.log(share, 2)
    return acc


def profile():
    """Report the scanning vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "rules": list(RULES),
        "severity": dict(SEVERITY),
        "token": {"min": MIN_TOKEN, "max": MAX_TOKEN},
        "layers": MAX_LAYERS,
        "entropy_min": ENTROPY_MIN,
        "allow_suffix": ALLOW_SUFFIX,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "findings": [],
        "audit": [],
    }


def _candidate(path, line, column, text):
    return {
        "state": "collected",
        "stage": "collect",
        "path": path,
        "line": line,
        "column": column,
        "text": text,
    }


def collect(files):
    """Turn file contents into raw token candidates."""
    if not isinstance(files, list) or not files or len(files) > MAX_FILES:
        _fail()
    candidates = []
    for item in files:
        if not isinstance(item, dict) or set(item) != set(FILE_KEYS):
            _fail()
        path = item["path"]
        text = item["text"]
        if not isinstance(path, str) or not isinstance(text, str):
            _fail()
        if not path or len(text) > MAX_FILE_CHARS:
            _fail()
        for number, line in enumerate(text.split("\n"), start=1):
            stripped = line.strip()
            if PEM.match(stripped) is not None:
                candidates.append(_candidate(path, number, line.find(stripped), stripped))
                continue
            for found in TOKEN.finditer(line):
                candidates.append(_candidate(path, number, found.start(), found.group(0)))
    if len(candidates) > MAX_CANDIDATES:
        _fail()
    return {
        "state": "collected",
        "stage": "collect",
        "stages": [STAGES[0]],
        "files": len(files),
        "candidates": candidates,
        "count": len(candidates),
        "findings": [],
    }


def _encoding(text):
    if len(text) < 8:
        return None
    if HEX_CHARS.fullmatch(text) is not None and len(text) % 2 == 0:
        body = _printable(bytes.fromhex(text))
        if body is not None:
            return "hex", body
    padded = text + "=" * (-len(text) % 4)
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", padded) is not None:
        try:
            body = _printable(base64.b64decode(padded, validate=True))
        except (ValueError, TypeError):
            body = None
        if body is not None:
            return "base64", body
    return None


def decode(candidate):
    """Unwrap at most two encoding layers around a candidate token."""
    if candidate.get("stage") != "collect":
        return candidate
    text = candidate["text"]
    layers = []
    while True:
        step = _encoding(text)
        if step is None:
            break
        if len(layers) >= MAX_LAYERS:
            _fail()
        layers.append(step[0])
        text = step[1]
    return {
        "state": "decoded",
        "stage": "decode",
        "stages": list(STAGES[:2]),
        "path": candidate["path"],
        "line": candidate["line"],
        "column": candidate["column"],
        "token": text,
        "raw": candidate["text"],
        "layers": layers,
    }


def classify(decoded):
    """Match the unwrapped token against the provider rules."""
    if decoded.get("stage") != "decode":
        return decoded
    token = decoded["token"]
    if not isinstance(token, str) or len(token) < MIN_TOKEN or len(token) > MAX_TOKEN:
        return dict(decoded, stage="classify", stages=list(STAGES[:3]), finding=None)
    rule = None
    if PEM.match(token) is not None:
        rule = "pem_key"
    elif AKID.match(token) is not None:
        rule = "aws_akid"
    elif HEX_SECRET.match(token) is not None:
        rule = "hex_secret"
    elif B64_SECRET.match(token) is not None:
        rule = "b64_secret"
    if rule is None:
        return dict(decoded, stage="classify", stages=list(STAGES[:3]), finding=None)
    strength = round(entropy(token), 3)
    if rule in ENTROPIC and strength < ENTROPY_MIN:
        return dict(decoded, stage="classify", stages=list(STAGES[:3]), finding=None)
    finding = {
        "id": hashlib.sha256(
            ("%s|%d|%d|%s" % (decoded["path"], decoded["line"], decoded["column"], rule)).encode("utf-8")
        ).hexdigest()[:12],
        "path": decoded["path"],
        "line": decoded["line"],
        "column": decoded["column"],
        "rule": rule,
        "severity": SEVERITY[rule],
        "suppressed": False,
        "layers": list(decoded["layers"]),
        "length": len(token),
        "entropy": strength,
        "token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest()[:16],
    }
    return dict(decoded, stage="classify", stages=list(STAGES[:3]), finding=finding)


def _allow_entries(allowlist):
    if not isinstance(allowlist, list) or len(allowlist) > 16:
        _fail()
    entries = []
    for entry in allowlist:
        if not isinstance(entry, dict) or set(entry) != set(ALLOW_KEYS):
            _fail()
        path = entry["path"]
        rule = entry["rule"]
        if not isinstance(path, str) or not isinstance(rule, str):
            _fail()
        if not path.endswith(ALLOW_SUFFIX) or rule not in RULES + ("*",):
            _fail()
        entries.append((path, rule))
    return entries


def gate(findings, allowlist):
    """Deduplicate, apply the allowlist and decide whether the push blocks."""
    if not isinstance(findings, list):
        _fail()
    entries = _allow_entries(allowlist)
    seen = set()
    kept = []
    for finding in findings:
        key = (finding["path"], finding["rule"], finding["token_sha256"])
        if key in seen:
            continue
        seen.add(key)
        covered = any(
            finding["path"].startswith(path) and (rule == "*" or rule == finding["rule"])
            for path, rule in entries
        )
        item = dict(finding)
        if covered:
            item["suppressed"] = True
            item["severity"] = "info"
        kept.append(item)
    kept.sort(key=lambda entry: (entry["path"], entry["line"], entry["column"]))
    blocking = [
        item["id"] for item in kept if item["severity"] == "high" and not item["suppressed"]
    ]
    return {
        "state": "gated",
        "stage": "gate",
        "stages": list(STAGES[:4]),
        "findings": kept,
        "blocking": blocking,
        "suppressed": [item["id"] for item in kept if item["suppressed"]],
    }


def emit(gated):
    """Emit the scan result and its audit record."""
    if gated.get("stage") != "gate":
        return gated
    findings = [dict(item) for item in gated["findings"]]
    blocked = bool(gated["blocking"])
    if blocked:
        state, reason = "blocked", "policy_violation"
    elif not findings:
        state, reason = "clean", "no_findings"
    elif all(item["suppressed"] for item in findings):
        state, reason = "clean", "all_suppressed"
    else:
        state, reason = "clean", "no_blocking_finding"
    digest = hashlib.sha256(
        "".join(sorted(item["id"] for item in findings)).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "state": state,
        "stage": "emit",
        "stages": list(STAGES),
        "reason": reason,
        "findings": findings,
        "blocking": list(gated["blocking"]),
        "audit": [
            {
                "findings": len(findings),
                "blocking": len(gated["blocking"]),
                "suppressed": len(gated["suppressed"]),
                "digest": digest,
            }
        ],
    }


def run_scan(bundle):
    """Drive collect, decode, classify, gate and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("collect", "malformed_bundle")
    files = bundle["files"]
    allowlist = bundle["allowlist"]
    try:
        collected = collect(files)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("collect", "malformed_files")
    findings = []
    for candidate in collected["candidates"]:
        try:
            unwrapped = decode(candidate)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("decode", "too_deep")
        try:
            classified = classify(unwrapped)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("classify", "malformed_candidate")
        if classified.get("finding") is not None:
            findings.append(classified["finding"])
    try:
        gated = gate(findings, allowlist)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("gate", "invalid_allowlist")
    return emit(gated)