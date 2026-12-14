# -*- coding: utf-8 -*-
"""One secret-safe text policy for every string that is persisted or
returned (Phase 4 remediation, F1 — Big Chat 2026-12-13).

Why this module exists
----------------------
`vektor_cloud.receipts.redact()` removes *recognizable credential
shapes* (sk-, ghp_, AKIA…, `token=…`, PEM blocks, …). The independent
reviewer reproduced the gap: `echo FAKESECRETVALUE123456` carries a
bare value with no recognizable shape, so shape-based redaction alone
left it intact in the receipts DB and in the approval response.

The policy here has three layers, applied in this order:

1. SHAPE (`redact`): credentials that announce themselves.
2. STRUCTURE, for command text we echo (approval window, receipts,
   responses): argument values that look like opaque blobs are masked
   by a documented heuristic. A bare value like
   ``FAKESECRETVALUE123456`` is masked because it is a long, mixed
   alphanumeric, non-path, non-flag token. The heuristic is stated
   plainly: it is a *reduction* of exposure, not a proof that every
   arbitrary bare string is a secret. Nothing here claims otherwise.
3. IDENTITY, for text derived from a command we ran (stdout, stderr,
   exception messages): every token of that exact command (>= 4
   chars) is removed from the derived text no matter what it looks
   like. This layer needs no guess: the command is known, so its
   tokens are known.

Layer 3 is the one that matters after execution: whatever the model
put in the command — shaped or not — cannot come back out through
output we echo. Layer 2 keeps a secret from being *stored* as the
command in the first place.

Fingerprints stay intact: masking only affects the echoed copy. The
raw command is what `_shell_fingerprint()` hashes and what the sandbox
executes, exactly as before.
"""
from __future__ import annotations

import hashlib
import re

from vektor_cloud.receipts import redact

# Shared mask token. Same spelling `redact()` uses, so receipts stay
# grep-able with one pattern.
MASK = "[REDACTED]"

# A token this long (after stripping quotes/punctuation) with BOTH a
# letter and a digit, no path separator, and no leading dash is treated
# as an opaque value worth masking. 8 is the shortest length at which
# "12345678" is not a quantity but is not a word either.
OPAQUE_MIN_CHARS = 8

# Derived text (stdout/stderr/errors) has its command tokens removed
# down to this length: "hi" (2) survives, "abc123" (6) does not.
DERIVED_MIN_CHARS = 4

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
# Split on whitespace but keep the separators so joining is lossless.
_SPLIT_RE = re.compile(r"(\s+)")
_CORE_STRIP = "'\"`()[]{}<>;,|&*"


def _core(token: str) -> str:
    """The token with wrapping quotes/shell punctuation removed."""
    return token.strip(_CORE_STRIP)


def tokens(text: str) -> list[str]:
    """Whitespace-separated tokens of `text` (quotes not parsed)."""
    return [part for part in _SPLIT_RE.split(text or "")
            if part and not part.isspace()]


def is_value_shaped(token: str) -> bool:
    """Heuristic: does this token look like an opaque VALUE?

    True for long, mixed alphanumeric tokens that are not flags and
    not paths: ``FAKESECRETVALUE123456``, ``s3cr3tV4lue``,
    ``user:pw@host``. False for flags (``-H``), paths
    (``/tmp/x``), plain words (``deploy``), numbers (``2026``) and
    short tokens. Documented in the module docstring as a reduction
    of exposure, not a completeness claim.
    """
    core = _core(token)
    if len(core) < OPAQUE_MIN_CHARS:
        return False
    if core.startswith("-"):
        return False
    if "/" in core or "\\" in core:
        return False
    if "@" in core and ":" in core:
        return True  # userinfo in a URL/DSN — always a credential
    return (any(ch.isdigit() for ch in core)
            and any(ch.isalpha() for ch in core))


def scrub_command(command: str) -> str:
    """The echo/persistence form of a shell command.

    Shape-redacted, and every value-shaped token masked. Whitespace and
    token ORDER are preserved, so the owner can still read the program,
    the flags and the shape of the action; only opaque values are
    hidden. `command_echo()` carries the hash of the raw command so the
    exact action stays verifiable.
    """
    parts = []
    for part in _SPLIT_RE.split(command or ""):
        if not part or part.isspace():
            parts.append(part)
            continue
        parts.append(MASK if is_value_shaped(part) else part)
    return redact("".join(parts))


def command_echo(command: str, cap: int = 2000) -> dict:
    """Everything a response/receipt may carry about one command.

    ``command`` is the masked echo, ``command_sha256`` is the full
    sha256 of the RAW command (so masking cannot hide which exact
    command was staged/approved), and ``command_redacted`` says
    whether masking changed anything.
    """
    raw = command or ""
    masked = scrub_command(raw)[:cap]
    return {"command": masked,
            "command_redacted": masked != raw[:cap],
            "command_sha256": hashlib.sha256(
                raw.encode("utf-8", "replace")).hexdigest()}


def command_values(command: str) -> set[str]:
    """Every substring of `command` that must not come back out.

    Whole whitespace tokens AND the parts around ``=``/``:``/``,``/``;``
    — ``token=SECRET1234`` contributes both ``token=SECRET1234`` and
    ``SECRET1234``, so a value echoed bare (or inside a label) still
    matches. Length floor keeps short words like ``hi`` readable.
    """
    values = set()
    for tok in tokens(command):
        core = _core(tok)
        if len(core) >= DERIVED_MIN_CHARS:
            values.add(tok)
        for part in re.split(r"[=:,;]+", tok):
            part = _core(part)
            if len(part) >= DERIVED_MIN_CHARS:
                values.add(part)
    return values


def scrub_derived(text, command: str | None = None) -> str:
    """Text derived from a command (stdout/stderr/error/exception).

    Shape-redacted, then every whitespace token of `command` at or
    above DERIVED_MIN_CHARS — and every value part of it — is removed
    from the text. Identity, not guesswork. Longest first, so a token
    that contains another is replaced before its substring.
    """
    raw = "" if text is None else str(text)
    cleaned = redact(raw)
    needles = command_values(command) if command else set()
    for tok in sorted(needles, key=len, reverse=True):
        if tok and tok in cleaned:
            cleaned = cleaned.replace(tok, MASK)
    return cleaned


def sanitize_output(text, command: str | None = None,
                    cap: int = 4000) -> str:
    """Safe-output policy for anything returned to the browser.

    Strip ANSI/control sequences, apply `scrub_derived`, then cap with
    a visible truncation marker. Callers must not return raw command
    output by any other path.
    """
    raw = "" if text is None else str(text)
    cleaned = _CONTROL_RE.sub("", _ANSI_RE.sub("", raw))
    cleaned = scrub_derived(cleaned, command)
    if len(cleaned) > cap:
        return cleaned[:cap] + "\n[truncated]"
    return cleaned
