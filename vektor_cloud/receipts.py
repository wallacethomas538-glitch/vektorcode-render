"""Receipts — a receipt for every consequential decision (Phase 6).

Local-first: append-only JSONL file under ~/.vektor/. No cloud, no sync.
Append-only: no update/delete API exists, by design.
"""
import json
import os
import re
import secrets
import time

# Credential shapes redact() must catch (Big Chat remediation round 2,
# Dec 5, 2026). Order matters: whole-block shapes first, then specific
# token formats, then generic assignments. Patterns are anchored to
# credential-shaped contexts so ordinary prose survives untouched.
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL)
# Unterminated PEM block: the BEGIN marker plus the base64-ish lines
# that follow it (bounded so trailing prose is not swallowed). The
# separator also matches the literal \n of a JSON dump, so redaction
# inside serialized receipts catches the whole key body.
_PEM_OPEN_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:(?:\\n|\s)*[A-Za-z0-9+/=]{16,})*")

_TOKEN_SHAPE_RES = (
    re.compile(r"LLM_[A-Za-z0-9]+"),
    re.compile(r"sk-[A-Za-z0-9]+"),
    # GitHub tokens: classic + fine-grained PATs.
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    # AWS access key IDs (long-term AKIA + session ASIA).
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # JWTs: three base64url segments, header starts with eyJ.
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    # Slack tokens.
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    # Google API keys.
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
)

_BEARER_RE = re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._\-+/=]{8,}")

# Generic credential assignments: a credential-named key, = or :, then
# a value. The key must be a whole token (optional surrounding quotes)
# so prose like "the password is hunter2" (no adjacent = or :) is left
# alone. The value stops at quotes/whitespace/JSON punctuation so
# redacting inside a JSON dump keeps the JSON valid.
_CREDENTIAL_KEYS = (
    r"password|passwd|pwd|secret|client[_-]?secret|token|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"api[_-]?key|private[_-]?key|aws[_-]?secret[_-]?access[_-]?key")
_ASSIGNMENT_RE = re.compile(
    r"(?i)([\"']?(?:[A-Za-z0-9_]*?(?:"
    + _CREDENTIAL_KEYS
    + r"))[\"']?\s*[:=]\s*[\"']?)[^\"'\s,}]{4,}")

# Legacy pattern kept: *_API_KEY assignments with any prefix.
_API_KEY_RE = re.compile(
    r"([A-Za-z_]*_API_KEY[\"']?\s*[:=]\s*[\"']?)[^\"'\s,}]+")

# Long high-entropy values in key=value contexts: >=40 chars mixing
# upper, lower, and digits (base64-ish secrets). Key names that denote
# hashes/fingerprints/ids are exempt — receipts legitimately carry
# sha256 fingerprints, which are lowercase hex and would not match the
# mixed-case requirement anyway.
_HIGH_ENTROPY_RE = re.compile(
    r"(?i)([\"']?([A-Za-z_][A-Za-z0-9_]*)[\"']?\s*[:=]\s*[\"']?)"
    r"((?=[A-Za-z0-9+/=_-]*[a-z])(?=[A-Za-z0-9+/=_-]*[A-Z])"
    r"(?=[A-Za-z0-9+/=_-]*[0-9])[A-Za-z0-9+/=_-]{40,})")
_SAFE_KV_KEYS = ("hash", "fingerprint", "sha", "digest", "checksum",
                 "etag", "id", "uuid", "session_id", "staged_id")


def _high_entropy_sub(match):
    key = match.group(2).lower()
    if any(safe in key for safe in _SAFE_KV_KEYS):
        return match.group(0)
    return match.group(1) + "[REDACTED]"


def redact(text: str) -> str:
    """Replace key material with [REDACTED]. Never let a secret reach a log."""
    text = _PEM_BLOCK_RE.sub("[REDACTED]", text)
    text = _PEM_OPEN_RE.sub("[REDACTED]", text)
    for pattern in _TOKEN_SHAPE_RES:
        text = pattern.sub("[REDACTED]", text)
    text = _BEARER_RE.sub(r"\1 [REDACTED]", text)
    text = _ASSIGNMENT_RE.sub(r"\1[REDACTED]", text)
    text = _API_KEY_RE.sub(r"\1[REDACTED]", text)
    text = _HIGH_ENTROPY_RE.sub(_high_entropy_sub, text)
    return text


class ReceiptLog:
    def __init__(self, path: str | None = None):
        self.path = path or os.path.expanduser(
            "~/.vektor/vektorcode_receipts.jsonl")
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)

    def issue(self, action: str, gate: dict, result: dict,
              approved_by: str | None = None) -> dict:
        entry = {"id": "rcpt-" + secrets.token_hex(4),
                 "ts": time.time(),
                 "action": redact(action),
                 "allowed": gate["allowed"],
                 "mode": gate["mode"],
                 "result_summary": redact(str(result))[:500],
                 "approved_by": approved_by,
                 "money_moved": False,
                 "sent": False}
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return entry
