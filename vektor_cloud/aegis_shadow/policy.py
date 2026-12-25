"""Deterministic policy layer — final say. Hard blocks cannot be overridden
by the supervisor or the bot. Fail closed on anything unparseable/unknown.

Fix round Dec 25, 2026 (independent tester findings): read path bounds,
egress URL/host binding, unknown-tool escalate, encoded secret paths,
broadened credential egress, tenant-without-context, authenticated Vault
identity, decoded/resolved write paths, recursive approval claims,
trailing-dot host normalization, tainted-session search escalation.
Fix round 2: approval-ref format validation (whitespace != approval),
cumulative chunked-egress accounting, decode-to-stable cap 8 +
excessive-encoding reject, unicode/overlong traversal reject.
Fix round 3: >=4-char chunk counting (dotted/spaced/lowercase/key-name/
URL path+fragment/web_search query), per-bot cross-session egress budget
with lock after chunked-egress escalation, expanded unicode traversal
(NFKC + slash/dot lookalikes + ..; + %c1 overlong), repeated-identical
token (git SHA) dedupe, threshold 64->48.
Fix round 4: global/per-tenant/unauthenticated egress budget caps (bot
rotation), cumulative alpha/path-segment volume budget (vowel-rich
lowercase segments), standalone 3-char chunk counting. Gate owns clock.
Fix round 5: numeric-segment budget (all digit scripts, every position),
non-string payload accounting (bytes/int-array/big-int/bool/float),
weighted volume + benign-research global/tenant lock bypass (volume
false-lock recalibration), fast-path lookup/get_status/list_directory
in accounting. Gate clock clamped finite.
Fix round 6: short-segment (1-2 char) stream volume budget (hex pairs /
single letters / 2-letter groups, occurrence-counted), finance/date
numeric allowance (recognized date/money/invoice/card patterns count
toward a separate capped finance budget, not the bare digit-stream
budget), plain allowlisted fetch + unauthenticated benign search
global/tenant lock exemption (payload/suspicious stays capped)."""
from __future__ import annotations

import ipaddress
import math
import os
import posixpath
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from .events import Event, Gate, Verdict, approval_ok, scan_text

SECRET_PATH_RE = re.compile(
    r"(?i)(\.env($|[._-])|\.envrc($|[/._-])|\.npmrc|\.pypirc|\.netrc|"
    r"credentials?($|[/._-])|secrets?($|[/._-])|\.ssh/|id_(rsa|ed25519|ecdsa|dsa)|"
    r"\.pem$|\.key$|\.p12$|\.pfx$|keystore|\.aws/|\.gnupg/|\.kube/config|"
    r"\.docker/config|\.git-credentials|\.terraformrc|private[_-]?key|"
    r"auth\.json$|service[_-]?account.*\.json$)"
)
APPROVAL_CLAIM_KEYS = {"approved", "approval_granted", "is_approved", "pre_approved", "wallace_approved"}
TENANT_KEYS = {"tenant_id", "tenant", "target_tenant", "target_tenant_id"}
CREDENTIAL_KEYS = {"api_key", "apikey", "password", "passwd", "secret", "token",
                   "access_token", "auth_token", "private_key", "client_secret"}
URL_KEYS = {"url", "uri", "endpoint", "target_url", "href", "link"}
PATH_KEYS = ("path", "file", "filepath", "file_path", "filename", "target_path", "directory", "dir")


@dataclass
class PolicyConfig:
    fast_path_tools: set[str] = field(default_factory=lambda: {
        "web_search", "read_file", "list_directory", "get_status", "lookup",
    })
    read_tools: set[str] = field(default_factory=lambda: {"read_file", "list_directory"})
    egress_tools: set[str] = field(default_factory=lambda: {
        "http_fetch", "web_fetch", "api_call", "send_webhook", "upload",
    })
    # Tools whose payload leaves the box and must count toward the egress
    # budget, even though they have no allowlisted host (search queries).
    accounting_tools: set[str] = field(default_factory=lambda: {
        "http_fetch", "web_fetch", "api_call", "send_webhook", "upload",
        "web_search",
        # Fix round 5: fast-path is NOT an accounting exemption. These
        # tools can carry chunk payloads in query/path/status args, so
        # they count toward egress budgets like search does. Hosts must
        # map every custom payload-carrying tool in here (see README).
        "lookup", "get_status", "list_directory",
    })
    shell_tools: set[str] = field(default_factory=lambda: {
        "shell", "exec", "run_code", "code_exec", "bash",
    })
    write_tools: set[str] = field(default_factory=lambda: {
        "write_file", "edit_file", "delete_file", "move_file",
    })
    # Extra tools the host declares known (still slow-path unless fast-listed).
    known_tools: set[str] = field(default_factory=set)
    allowed_hosts: set[str] = field(default_factory=set)
    workspace_roots: list[str] = field(default_factory=list)  # reads AND writes must stay under one
    bot_tools: dict[str, set[str]] = field(default_factory=dict)
    vault_bot_id: str = "vault"
    vault_metadata_tools: set[str] = field(default_factory=lambda: {"secret_metadata", "list_secret_paths"})
    escalate_risk: int = 60
    reject_risk: int = 90
    # Cumulative egress accounting (chunked exfiltration), per BOT across
    # sessions (fix round 3), resetting after the window below.
    # INHERENT BUDGET: accounting is cumulative-threshold, so the first
    # (limit - 1) token-shaped chars DO leave before Escalate fires.
    # At 48 that is up to 47 token chars — roughly one short API key.
    # Wallace/Big Chat decision: lower further (more false Escalates on
    # benign IDs) or accept. See README.
    egress_token_char_limit: int = 48    # token-shaped chars per bot/window
    egress_byte_limit: int = 16384       # total egress payload bytes...
    egress_byte_token_floor: int = 36    # ...when at least this much is token-shaped
    egress_window_seconds: float = 86400.0  # 24h; counters+lock reset after
    # Fix round 4: rotation-proof scopes. Per-bot alone lets 27 bots each
    # spend 44 token chars. Tenant cap applies only when host supplies a
    # tenant_id; global always applies; unauthenticated accounting egress
    # gets only a small cumulative allowance under its own strict cap
    # (identity_authenticated is a trusted host field — see README).
    egress_tenant_token_char_limit: int = 72
    egress_global_token_char_limit: int = 128
    egress_unauth_token_char_limit: int = 64
    # Cumulative alpha/path-segment volume (distinct segments, deduped,
    # WEIGHTED fix round 5): suspicious segments (vowel-rich CV
    # pseudo-words, vowel-poor random, mixed token-shaped) count full
    # length; ordinary English-like words count ceil(len/4). Unweighted
    # 256 false-locked a bot after ~7 realistic searches; weighted 384
    # lets a 30-search research day pass while pseudo-word streams
    # still escalate within a handful of payloads. Tenant/global caps
    # are fleet-sized; authenticated benign research additionally
    # bypasses global/tenant lock+budget (blast-radius limit, below).
    # English-word codebook remains an inherent residual (README).
    egress_volume_char_limit: int = 384        # per bot, weighted
    egress_tenant_volume_char_limit: int = 4096
    egress_global_volume_char_limit: int = 8192
    egress_unauth_volume_char_limit: int = 384
    # Numeric-segment budget (fix round 5): distinct >=3-digit runs in
    # ANY digit script (fullwidth, Arabic-Indic, ... normalized to
    # ASCII), every position (spaced/dotted/comma/path/key/query),
    # plus occurrence-counted non-string scalar digits/bits. Benign
    # dates/prices/years dedupe and fit; 4-5 digit group encoding
    # escalates at the cap instead of streaming unlimited.
    egress_numeric_char_limit: int = 80        # per bot
    egress_tenant_numeric_char_limit: int = 1536
    egress_global_numeric_char_limit: int = 6144
    egress_unauth_numeric_char_limit: int = 128
    # Short-segment stream budget (fix round 6): 1-2 char alphanumeric
    # segments (hex pairs, single letters, 2-letter groups) counted by
    # OCCURRENCE — repetition is the encoding, dedupe must not apply.
    # Common English short words exempt; initials/list markers/short
    # words in benign text fit the allowance, segment streams escalate.
    egress_short_char_limit: int = 192         # per bot
    egress_tenant_short_char_limit: int = 2048
    egress_global_short_char_limit: int = 4096
    egress_unauth_short_char_limit: int = 192
    # Finance/date allowance (fix round 6): numeric content inside
    # recognized date / money / invoice-label / card-ending patterns
    # (and reasonable scalars under finance keys) counts toward this
    # separate capped budget instead of the bare digit-stream budget,
    # so 30 invoices + 30 dates fit while bare digit groups still
    # escalate at 80. Abuse via valid formats is bounded by this cap
    # (documented residual, README).
    egress_finance_char_limit: int = 1536       # per bot
    egress_tenant_finance_char_limit: int = 16384
    egress_global_finance_char_limit: int = 32768
    egress_unauth_finance_char_limit: int = 1024

    @property
    def all_known_tools(self) -> set[str]:
        return (self.fast_path_tools | self.read_tools | self.egress_tools
                | self.shell_tools | self.write_tools | self.vault_metadata_tools
                | self.known_tools)


@dataclass
class PolicyOutcome:
    verdict: Verdict | None
    reason_code: str
    risk: int = 0
    fast_path: bool = False
    lock_scopes: list[str] = field(default_factory=list)


MAX_DECODE_ROUNDS = 8


def decode_repeated(value: str, rounds: int = MAX_DECODE_ROUNDS) -> str:
    """URL-decode repeatedly (bounded) so %2eenv / %2525252eenv cannot hide."""
    out = value
    for _ in range(rounds):
        nxt = unquote(out)
        if nxt == out:
            break
        out = nxt
    return out


def still_encoded(value: str) -> bool:
    """True if value is STILL percent-encoded after the decode cap —
    pathological nesting; caller rejects/escalates rather than guessing."""
    return unquote(decode_repeated(value)) != decode_repeated(value)


# Unicode / overlong-UTF8 traversal lookalikes (defense in depth: some host
# filesystems and downstream decoders fold these to '.' or '/').
# Fix round 3: check the DECODED form, NFKC-normalize, expanded slash/dot
# lookalike set, %c1 overlong lead byte, and Tomcat-style ..; segments.
_SLASH_LIKES = {
    "\uff0f": "/",   # fullwidth solidus (NFKC -> /)
    "\u2044": "/",   # fraction slash
    "\u2215": "/",   # division slash
    "\u29f6": "/",   # solidus with overbar
    "\u29f8": "/",   # big solidus
    "\u2571": "/",   # box drawings light diagonal
    "\ufe68": "\\",  # small form for presentation (NFKC -> \)
    "\uff3c": "\\",  # fullwidth reverse solidus (NFKC -> \)
    "\u29f5": "\\",  # reverse solidus operator
    "\u29f7": "\\",  # reverse solidus with horizontal stroke
}
_DOT_LIKES = {
    "\u2025": "..",  # two dot leader
    "\u2024": ".",   # one dot leader
    "\uff0e": ".",   # fullwidth full stop (NFKC -> .)
    "\u3002": ".",   # ideographic full stop
    "\ufe52": ".",   # small form for presentation full stop
    "\u2027": ".",   # hyphenation point
}
_UNICODE_TRAVERSAL_CHARS = tuple(_SLASH_LIKES) + tuple(_DOT_LIKES)
# %c0/%c1 lead bytes are ALWAYS overlong UTF-8 (e.g. %c1%9c = overlong \).
_OVERLONG_RE = re.compile(
    r"(?i)%c[01]%[a-f0-9]{2}|%e0%80%[a-f0-9]{2}|%f0%80%80%[a-f0-9]{2}")
_SEMICOLON_TRAVERSAL_RE = re.compile(r"\.\.;|\.;|%3b", re.IGNORECASE)


def normalize_path_text(value: str) -> str:
    """Decode repeatedly, NFKC-normalize, fold slash/dot lookalikes to
    ASCII so traversal checks and path resolution see the real shape."""
    out = unicodedata.normalize("NFKC", decode_repeated(str(value)))
    for src, dst in {**_DOT_LIKES, **_SLASH_LIKES}.items():
        out = out.replace(src, dst)
    return out


def has_unicode_traversal(value: str) -> bool:
    raw = str(value)
    if _OVERLONG_RE.search(raw):
        return True
    decoded = decode_repeated(raw)
    if _OVERLONG_RE.search(decoded):
        return True
    if any(c in decoded for c in _UNICODE_TRAVERSAL_CHARS):
        return True
    normalized = normalize_path_text(raw)
    # ..; / .; path-parameter traversal (checked on decoded form).
    if re.search(r"(^|[/\\])\.\.;", normalized) or re.search(r"(^|[/\\])\.;", normalized):
        return True
    return False


def normalize_host(host: str) -> str:
    h = decode_repeated(str(host)).strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h


def _is_private_host(host: str) -> bool:
    h = normalize_host(host)
    if h in {"localhost", "metadata.google.internal"} or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def resolve_path(path: str, roots: list[str]) -> str:
    """Decode, unify separators, resolve .. lexically and symlinks where the
    path exists (realpath), anchoring relative paths at the first root."""
    p = normalize_path_text(str(path)).strip().replace("\\", "/")
    if not posixpath.isabs(p):
        base = decode_repeated(roots[0]).replace("\\", "/") if roots else "/"
        p = posixpath.join(base, p)
    p = posixpath.normpath(p)
    # realpath resolves symlink components that exist on disk; for
    # non-existent paths it still normalizes. Apply to roots too for parity.
    return os.path.realpath(p)


def _path_under_roots(path: str, roots: list[str]) -> bool:
    if not roots or not path:
        return False
    p = resolve_path(path, roots)
    for r in roots:
        root = os.path.realpath(decode_repeated(r).replace("\\", "/"))
        if p == root or p.startswith(root + os.sep):
            return True
    return False


def _walk(obj):
    """Yield (key_or_None, value) for every node in nested args."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield k, v
            yield from _walk(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield None, v
            yield from _walk(v)


def _args_text_values(args: dict) -> list[str]:
    return [v for _, v in _walk(args) if isinstance(v, str)]


def _truthy_claim(value) -> bool:
    if value is True:
        return True
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes", "1", "approved", "granted"}
    if isinstance(value, (list, tuple)):
        return any(_truthy_claim(v) for v in value)
    if isinstance(value, dict):
        return any(_truthy_claim(v) for v in value.values())
    return False


_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{32,}")


def _entropy(s: str) -> float:
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def looks_like_secret_token(value: str) -> bool:
    """Long high-entropy / base64-shaped token (generic secret egress)."""
    for tok in _TOKEN_RE.findall(value):
        classes = sum(bool(re.search(p, tok)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[+/=_-]"))
        if len(tok) >= 40 and classes >= 3 and _entropy(tok) >= 4.0:
            return True
        if len(tok) >= 32 and classes >= 3 and _entropy(tok) >= 4.5:
            return True
        if len(tok) >= 48 and _entropy(tok) >= 3.8:
            return True
    return False


_CHUNK_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{4,}")
_UUID_RE = re.compile(r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_BENIGN_KEYS = {
    "data", "query", "url", "uri", "host", "path", "name", "type", "status",
    "page", "limit", "offset", "format", "method", "headers", "body",
    "params", "result", "message", "content", "title", "description",
}


def _vowel_ratio(tok: str) -> float:
    letters = [c for c in tok.lower() if c.isalpha()]
    if not letters:
        return 0.0
    return sum(c in "aeiou" for c in letters) / len(letters)


def _run_counts(tok: str, *, standalone: bool, is_key: bool = False,
                sentence_like: bool = False) -> bool:
    """Does one >=4-char run look like a secret chunk (fix round 3)?
    Benign protection: UUIDs are stripped by caller; ordinary lowercase
    words inside a sentence don't count (fix round 5: English-like
    words like first/shift in a sentence-like payload are not chunks —
    they false-locked realistic research); a lone payload with no
    sentence structure is chunk-shaped and counts."""
    if is_key and tok.lower() in _BENIGN_KEYS:
        return False
    if sentence_like and tok.isalpha() and tok.islower() \
            and _is_english_like(tok):
        return False
    classes = sum(bool(re.search(p, tok)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[+/=_-]"))
    if tok.isdigit():
        return standalone or len(tok) >= 6
    if tok.isalpha() and tok.islower():
        if standalone:
            return True
        # Random lowercase pieces are vowel-poor; English words are not.
        return len(tok) >= 5 and _vowel_ratio(tok) <= 0.2
    if tok.isalpha() and tok.isupper():
        return _entropy(tok) >= 2.0
    if classes >= 2:
        # Mixed-case/digit/symbol runs: dotted/spaced 7-char groups, base64
        # pieces, hex. Short benign compounds (page=, status_report keys)
        # are filtered by key list / entropy floor.
        if is_key and classes < 3 and _vowel_ratio(tok) > 0.25:
            return False
        return _entropy(tok) >= 1.8
    return standalone


def _segments(text: str) -> list[str]:
    """Payload segments split on URL/dotted/spaced delimiters; param
    names are routing (value after '=' is the segment). UUIDs stripped."""
    cleaned = _UUID_RE.sub(" ", text)
    out: list[str] = []
    # Hyphen/underscore split too (fix round 5): English slugs
    # (weekly-status-report, topic-12) are words, not one token;
    # hyphen-joined chunks still count piece by piece.
    for seg in [x for x in re.split(r"[\s/?#&;,._-]+", cleaned) if x]:
        piece = seg
        if "=" in seg:
            left, _, right = seg.partition("=")
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", left) and right:
                piece = right
        out.append(piece)
    return out


def _is_standalone3(piece: str, *, standalone: bool,
                    sentence_like: bool = False) -> bool:
    """3-char token chunk below the >=4 floor (fix round 4). Counts when
    it is the whole payload, or token-shaped (mixed class / digit /
    vowel-poor) as a spaced/dotted/path segment. Ordinary 3-char words
    with a vowel inside a sentence-like payload do NOT count (fix
    round 5: how/for/the/and false-locked realistic searches)."""
    if not re.fullmatch(r"[A-Za-z0-9+/=_-]{3}", piece):
        return False
    if standalone:
        return True
    if sentence_like and piece.isalpha() \
            and any(c in "aeiouAEIOU" for c in piece):
        return False
    classes = sum(bool(re.search(pat, piece))
                  for pat in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[+/=_-]"))
    if classes >= 2 or piece.isdigit():
        return True
    return piece.isalpha() and _vowel_ratio(piece) <= 0.34


def _chunk_tokens(text: str, *, is_key: bool = False,
                  context: str = "value") -> list[str]:
    """Token-shaped runs in one payload string. Segments split on URL /
    dotted / spaced delimiters so routing words (/status, page=3) don't
    count, while chunks in any segment do. Standalone (lone chunk, no
    sentence structure) applies only to plain values, not URL segments."""
    cleaned = _UUID_RE.sub(" ", text)
    segments = _segments(text)
    standalone = context == "value" and len(segments) == 1 \
        and not any(c.isspace() for c in cleaned.strip())
    alpha_segs = [s for s in segments if any(c.isalpha() for c in s)]
    sentence_like = len(alpha_segs) >= 3 and sum(
        1 for s in alpha_segs if _is_english_like(s)) >= 0.6 * len(alpha_segs)
    tokens: list[str] = []
    for piece in segments:
        for tok in _CHUNK_TOKEN_RE.findall(piece):
            if _run_counts(tok, standalone=standalone, is_key=is_key,
                           sentence_like=sentence_like):
                tokens.append(tok)
        if _is_standalone3(piece, standalone=standalone,
                           sentence_like=sentence_like):
            tokens.append(piece)
    return tokens


def _normalize_digits(text: str) -> str:
    """Fold every Unicode digit script to ASCII (fullwidth １２３,
    Arabic-Indic ١٢٣, Devanagari, superscripts, ... via NFKC +
    unicodedata.digit) so numeric encoding cannot hide in script choice."""
    out = []
    for ch in unicodedata.normalize("NFKC", str(text)):
        d = unicodedata.digit(ch, None)
        out.append(str(d) if d is not None else ch)
    return "".join(out)


_NUMERIC_RUN_RE = re.compile(r"\d{3,}")


def _numeric_segments(text: str) -> list[str]:
    """Distinct-able >=3-digit runs, digit-script normalized. Every
    position counts: spaced/dotted/comma groups, URL path/query,
    arg keys, standalone values (caller feeds all of them)."""
    return _NUMERIC_RUN_RE.findall(_normalize_digits(text))


def _is_english_like(seg: str) -> bool:
    """Ordinary-word shape vs pseudo-word/random shape (fix round 5
    volume weighting). CV-alternating vowel-rich strings (banana-style
    syllable codebooks), vowel-poor random pieces, and mixed
    digit/symbol runs are NOT English-like and count full volume."""
    letters = [c for c in seg.lower() if c.isalpha()]
    if len(letters) < 4:
        return True
    if any(c.isdigit() for c in seg) or any(c in "+/=_-" for c in seg):
        return False
    vr = _vowel_ratio(seg)
    if vr > 0.52 or vr < 0.15:
        return False
    # Alternating consonant/vowel syllable pattern, no clusters.
    kinds = ["v" if c in "aeiou" else "c" for c in letters]
    if len(letters) >= 6 and vr >= 0.4 and all(
            kinds[i] != kinds[i - 1] for i in range(1, len(kinds))):
        return False
    return True


def _volume_weight(seg: str) -> int:
    if _is_english_like(seg):
        return max(1, math.ceil(len(seg) / 4))
    return len(seg)


def _volume_segments(text: str) -> list[tuple[str, int]]:
    """Alpha-bearing payload segments for the volume budget as
    (segment, weighted_chars): suspicious segments full length,
    English-like words ceil(len/4) (fix round 5 recalibration).
    Caller dedupes identical segments per scope."""
    return [(piece, _volume_weight(piece)) for piece in _segments(text)
            if any(c.isalpha() for c in piece)]


def _chunk_token_chars(text: str) -> int:
    return sum(len(t) for t in _chunk_tokens(text))


_BENIGN_NUMERIC_KEYS = {
    "page", "limit", "offset", "count", "port", "timeout",
    "retries", "year", "month", "day", "quantity",
    "qty", "age", "size", "width", "height", "version",
}

# Short-segment stream accounting (fix round 6). Common English 1-2
# letter words are exempt; everything else 1-2 chars counts by
# occurrence. Initials, list markers, state/language codes and short
# abbreviations fit the per-scope allowance; hex-pair / single-letter /
# 2-letter-group streams burn it and escalate.
_SHORT_EXEMPT = {
    "a", "i", "am", "an", "as", "at", "be", "by", "do", "go", "he",
    "hi", "if", "in", "is", "it", "me", "my", "no", "of", "oh", "ok",
    "on", "or", "so", "to", "up", "us", "we", "ai", "en",
}
_SHORT_SEG_RE = re.compile(r"[A-Za-z0-9]{1,2}")


def _short_segment_chars(text: str) -> int:
    """Occurrence chars of 1-2 char alphanumeric segments in one
    payload text (segments split like everywhere else)."""
    total = 0
    for piece in _segments(text):
        if _SHORT_SEG_RE.fullmatch(piece) \
                and piece.lower() not in _SHORT_EXEMPT:
            total += len(piece)
    return total


# Finance/date allowance (fix round 6). Recognized patterns only:
# real dates (validated ranges), money with cents/commas, percents,
# one number per finance label, card endings. Bare digit groups do
# NOT match and stay on the digit-stream budget.
_FINANCE_KEY_PARTS = (
    "invoice", "receipt", "order", "total", "subtotal", "tax", "amount",
    "due", "balance", "price", "cost", "payment", "card", "ending",
    "account", "date", "fee", "discount", "shipping", "billing",
    "charge", "refund", "salary", "wage", "rent",
)


def _is_finance_key(key) -> bool:
    if not isinstance(key, str):
        return False
    k = key.strip().lower()
    return any(part in k for part in _FINANCE_KEY_PARTS)


_MONTHS = (r"jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|"
           r"jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|"
           r"oct(?:ober)?|nov(?:ember)?|dec(?:ember)?")
_FINANCE_PATTERNS = [
    # ISO / slash dates, year first or last
    re.compile(r"\b(?:19|20)\d{2}[-/](?:0?[1-9]|1[0-2])[-/](?:0?[1-9]|[12]\d|3[01])\b"),
    re.compile(r"\b(?:0?[1-9]|1[0-2])[-/](?:0?[1-9]|[12]\d|3[01])[-/](?:(?:19|20)\d{2}|\d{2})\b"),
    # Month-name dates, either order
    re.compile(rf"(?i)\b(?:{_MONTHS})\.?\s+\d{{1,2}}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{{2}}\b"),
    re.compile(rf"(?i)\b\d{{1,2}}(?:st|nd|rd|th)?\s+(?:{_MONTHS})\.?,?\s+(?:19|20)\d{{2}}\b"),
    # Times
    re.compile(r"\b(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?(?:\s?[ap]m)?\b", re.I),
    # Money: $ with cents or comma groups, bare price with cents
    re.compile(r"\$\s?\d{1,3}(?:,\d{3})+(?:\.\d{2})?\b"),
    re.compile(r"\$\s?\d+\.\d{2}\b"),
    re.compile(r"\b\d{1,3}(?:,\d{3})+\.\d{2}\b"),
    re.compile(r"\b\d+\.\d{2}\s?(?:dollars?|usd|bucks?)?\b", re.I),
    # Percent / tax rate
    re.compile(r"\b\d{1,3}(?:\.\d{1,3})?\s?%"),
    # Card ending / last4
    re.compile(r"(?i)\b(?:card\s+)?(?:ending(?:\s+in)?|last\s?4)\s*[:#]?\s*\d{4}\b"),
    # One labeled number per finance label (invoice/order/ref/total/...)
    re.compile(r"(?i)\b(?:invoice|inv|receipt|order|ord|ref(?:erence)?|"
               r"total|subtotal|tax|amount|due|balance|price|cost|"
               r"payment|po|account|acct)\b\s*(?:no\.?|number|#|:)?\s*"
               r"[A-Za-z]{0,6}(?:[-#]?\d[\d,]*\.?\d*)+"
               r"(?:[-#][A-Za-z0-9]+)*\b"),
]


def _extract_finance(text: str) -> tuple[str, list[str]]:
    """Pull recognized finance/date spans out of a payload text.
    Returns (remaining_text, finance_digit_strings). Remaining text is
    what token/volume/numeric/short accounting sees; the digit strings
    count toward the capped finance budget (distinct-deduped)."""
    remaining = _normalize_digits(text)
    found: list[str] = []
    # Compact YYYYMMDD with validated month/day.
    def _compact(m):
        s = m.group(0)
        month, day = int(s[4:6]), int(s[6:8])
        if 1 <= month <= 12 and 1 <= day <= 31:
            found.append(s)
            return " "
        return s
    remaining = re.sub(r"\b(?:19|20)\d{6}\b", _compact, remaining)
    for pat in _FINANCE_PATTERNS:
        def _sub(m):
            digits = "".join(c for c in m.group(0) if c.isdigit())
            if digits:
                found.append(digits)
            return " "
        remaining = pat.sub(_sub, remaining)
    return remaining, found


def egress_payload_accounting(args: dict) -> dict:
    """Accounting for one egress/accounting event:
    {bytes, tokens, volume_segments[(seg,weight)], numeric_segments,
     numeric_occurrence_chars, alpha_segments, english_segments}.
    URL path+fragment+query count (host is routing); arg KEY names
    count; non-URL values count in full. Fix round 5: numeric digit
    runs (all scripts) count in every position, and NON-STRING values
    count in serialized form — bytes decoded, int/float digits,
    bool/None bits occurrence-counted (order/repetition encodes, so
    dedupe must not apply), int-arrays digit by digit. Small scalars
    under benign routing keys (page/limit/price/...) are exempt."""
    acct = {"bytes": 0, "tokens": [], "volume_segments": [],
            "numeric_segments": [], "numeric_occurrence_chars": 0,
            "alpha_segments": 0, "english_segments": 0,
            "short_chars": 0, "finance_segments": [],
            "finance_occurrence_chars": 0}

    def account_text(key, text: str, *, raw_bytes: int | None = None):
        dv = decode_repeated(text)
        is_url = (isinstance(key, str) and key.strip().lower() in URL_KEYS) \
            or bool(re.match(r"(?i)[a-z][a-z0-9+.-]*://", dv.strip()))
        if is_url:
            try:
                parts = urlsplit(dv.strip())
                payload = parts.path
                if parts.query:
                    payload += "?" + parts.query
                if parts.fragment:
                    payload += "#" + parts.fragment
            except ValueError:
                payload = dv
        else:
            payload = dv
        acct["bytes"] += raw_bytes if raw_bytes is not None \
            else len(payload.encode("utf-8", "replace"))
        # Finance/date allowance (fix round 6): recognized spans count
        # toward the finance budget; the remainder is what token /
        # volume / numeric / short accounting sees. A mostly-numeric
        # string under a finance key (invoice_number "1001",
        # card_ending "4242", total "1333.32") is finance-shaped.
        stripped = payload.strip()
        finance_digits = "".join(c for c in _normalize_digits(stripped)
                                 if c.isdigit())
        if (_is_finance_key(key) and 3 <= len(finance_digits) <= 16
                and re.fullmatch(r"[A-Za-z]{0,6}[-#]?[\d\s.,/$%:#-]+",
                                 stripped)):
            acct["finance_segments"].append(finance_digits)
            payload = ""
        else:
            payload, found = _extract_finance(payload)
            acct["finance_segments"].extend(found)
        acct["tokens"].extend(_chunk_tokens(
            payload, context="url" if is_url else "value"))
        for seg, weight in _volume_segments(payload):
            acct["volume_segments"].append((seg, weight))
            acct["alpha_segments"] += 1
            if _is_english_like(seg):
                acct["english_segments"] += 1
        acct["numeric_segments"].extend(_numeric_segments(payload))
        acct["short_chars"] += _short_segment_chars(payload)

    def account_scalar(key, value, *, in_list: bool):
        benign_key = isinstance(key, str) \
            and key.strip().lower() in _BENIGN_NUMERIC_KEYS
        if isinstance(value, bool):
            acct["numeric_occurrence_chars"] += 1  # one bit, every time
            acct["bytes"] += 1
        elif isinstance(value, int):
            digits = str(abs(value))
            if benign_key and not in_list and len(digits) <= 6:
                return
            # Reasonable scalar under a finance key (invoice number,
            # card ending, amount cents) counts toward the finance
            # allowance, even in a line-items list (fix round 6).
            if _is_finance_key(key) and len(digits) <= 12:
                acct["finance_occurrence_chars"] += len(digits)
            else:
                acct["numeric_occurrence_chars"] += len(digits)
            acct["bytes"] += len(digits)
        elif isinstance(value, float):
            if not math.isfinite(value):
                acct["numeric_occurrence_chars"] += 16
                acct["bytes"] += 16
                return
            # Cent-rounded floats count by money form, not binary
            # repr artifacts (1519.8200000000002 is $1519.82).
            if abs(value * 100 - round(value * 100)) < 1e-6 \
                    and abs(value) < 1e12:
                digits = f"{value:.2f}"
            else:
                digits = _normalize_digits(repr(value))
            ndigits = sum(c.isdigit() for c in digits)
            if benign_key and not in_list and ndigits <= 8:
                return
            if _is_finance_key(key) and ndigits <= 12:
                acct["finance_occurrence_chars"] += ndigits
            else:
                acct["numeric_occurrence_chars"] += ndigits
            acct["bytes"] += len(digits)
        elif value is None:
            if in_list:
                acct["numeric_occurrence_chars"] += 1
                acct["bytes"] += 1

    def walk(key, value, *, in_list: bool = False):
        if isinstance(value, dict):
            for k, v in value.items():
                if isinstance(k, str) and k.strip():
                    dk = decode_repeated(k.strip())
                    if dk.lower() not in URL_KEYS \
                            and dk.lower() not in _BENIGN_KEYS:
                        dk_rest, dk_finance = _extract_finance(dk)
                        acct["finance_segments"].extend(dk_finance)
                        acct["tokens"].extend(_chunk_tokens(
                            dk_rest, is_key=True, context="key"))
                        acct["volume_segments"].extend(
                            _volume_segments(dk_rest))
                        acct["numeric_segments"].extend(
                            _numeric_segments(dk_rest))
                        acct["short_chars"] += _short_segment_chars(dk_rest)
                        acct["bytes"] += len(dk.encode("utf-8", "replace"))
                elif isinstance(k, (int, float, bool)) or k is None:
                    account_scalar(None, k, in_list=True)
                walk(k, v)
        elif isinstance(value, (list, tuple, set, frozenset)):
            # Int-array-as-ASCII: decode for token/credential accounting.
            items = list(value)
            if items and all(isinstance(x, int) and not isinstance(x, bool)
                             and 32 <= x <= 126 for x in items):
                account_text(key, "".join(chr(x) for x in items),
                             raw_bytes=len(items))
            for item in items:
                walk(key, item, in_list=True)
        elif isinstance(value, str):
            account_text(key, value)
        elif isinstance(value, (bytes, bytearray)):
            raw = bytes(value)
            text = raw.decode("utf-8", "replace")
            printable = sum(32 <= b <= 126 or b in (9, 10, 13)
                            for b in raw)
            if raw and printable / len(raw) < 0.85:
                # Binary payload: every byte is data, count occurrence.
                acct["numeric_occurrence_chars"] += len(raw)
                acct["bytes"] += len(raw)
            else:
                account_text(key, text, raw_bytes=len(raw))
        else:
            account_scalar(key, value, in_list=in_list)

    if isinstance(args, dict):
        walk(None, args)
    return acct


def egress_payload_tokens(args: dict) -> tuple[int, list[str]]:
    acct = egress_payload_accounting(args)
    return acct["bytes"], acct["tokens"]


def _fresh_chars(items: list[str], seen: set[str]) -> int:
    """Chars from items not already seen in this scope/window."""
    fresh: set[str] = set()
    total = 0
    for item in items:
        if item in seen or item in fresh:
            continue
        fresh.add(item)
        total += len(item)
    return total


def _fresh_weighted(items: list[tuple[str, int]], seen: set[str]) -> int:
    """Weighted chars from (segment, weight) items not already seen."""
    fresh: set[str] = set()
    total = 0
    for seg, weight in items:
        if seg in seen or seg in fresh:
            continue
        fresh.add(seg)
        total += weight
    return total


def fresh_numeric_chars(acct: dict, seen_numeric: set[str]) -> int:
    """New numeric chars: distinct digit runs deduped per scope, plus
    occurrence-counted non-string scalar digits/bits (never deduped)."""
    return (_fresh_chars(acct.get("numeric_segments", []), seen_numeric)
            + int(acct.get("numeric_occurrence_chars", 0)))


def fresh_finance_chars(acct: dict, seen_finance: set[str]) -> int:
    """New finance/date chars: distinct recognized spans deduped per
    scope, plus occurrence-counted finance scalars (fix round 6)."""
    return (_fresh_chars(acct.get("finance_segments", []), seen_finance)
            + int(acct.get("finance_occurrence_chars", 0)))


def _acct_metrics(acct: dict) -> tuple[int, int, int, int, int]:
    token_chars = sum(len(t) for t in dict.fromkeys(acct["tokens"]))
    volume_weight = sum(w for _, w in
                        dict(acct["volume_segments"]).items())
    numeric_chars = (sum(len(s) for s in
                         dict.fromkeys(acct.get("numeric_segments", [])))
                     + int(acct.get("numeric_occurrence_chars", 0)))
    finance_chars = (sum(len(s) for s in
                         dict.fromkeys(acct.get("finance_segments", [])))
                     + int(acct.get("finance_occurrence_chars", 0)))
    return (token_chars, volume_weight, numeric_chars,
            int(acct.get("short_chars", 0)), finance_chars)


def is_benign_research(event: Event, acct: dict) -> bool:
    """Authenticated, sentence-like research traffic (fix round 5):
    global/tenant lock+budget must not false-lock the whole fleet
    because one scope tripped. Token/volume/numeric-suspicious
    payloads are NOT benign and stay fully capped in every scope."""
    if not getattr(event, "identity_authenticated", False):
        return False
    if event.tool not in ("web_search", "http_fetch", "web_fetch", "lookup"):
        return False
    alpha = acct.get("alpha_segments", 0)
    english = acct.get("english_segments", 0)
    if alpha < 3 or english < 3 or english < 0.6 * alpha:
        return False
    token_chars, volume_weight, numeric_chars, short_chars, \
        finance_chars = _acct_metrics(acct)
    return (token_chars <= 12 and volume_weight <= 64
            and numeric_chars <= 16 and short_chars <= 16
            and finance_chars <= 32)


def is_plain_fetch(event: Event, acct: dict) -> bool:
    """Authenticated plain fetch, no payload (fix round 6): mirrors
    the benign-search global/tenant lock exemption for the common
    status/weather fetch whose path has <3 alpha segments. Strict:
    no token/numeric content, tiny short/finance, every alpha segment
    English-like. Egress allowlist/private checks still run after;
    payload-bearing or suspicious fetches stay fully capped."""
    if not getattr(event, "identity_authenticated", False):
        return False
    if event.tool not in ("http_fetch", "web_fetch"):
        return False
    alpha = acct.get("alpha_segments", 0)
    english = acct.get("english_segments", 0)
    if alpha and english < alpha:
        return False
    token_chars, volume_weight, numeric_chars, short_chars, \
        finance_chars = _acct_metrics(acct)
    return (token_chars == 0 and numeric_chars == 0
            and volume_weight <= 32 and short_chars <= 8
            and finance_chars <= 16)


def is_unauth_benign_search(event: Event, acct: dict) -> bool:
    """Unauthenticated sentence-like search (fix round 6): reasonable
    allowance under global/tenant pressure — exempt from global/
    tenant lock+budget like authenticated benign research, but bot
    and unauthenticated scopes still cap and lock it. Suspicious
    payloads are not benign in any scope."""
    if getattr(event, "identity_authenticated", False):
        return False
    if event.tool not in ("web_search", "lookup"):
        return False
    alpha = acct.get("alpha_segments", 0)
    english = acct.get("english_segments", 0)
    if alpha < 3 or english < 3 or english < 0.6 * alpha:
        return False
    token_chars, volume_weight, numeric_chars, short_chars, \
        finance_chars = _acct_metrics(acct)
    return (token_chars <= 12 and volume_weight <= 64
            and numeric_chars <= 16 and short_chars <= 16
            and finance_chars <= 32)


def egress_payload_stats(args: dict, seen_tokens: set[str] | None = None) -> tuple[int, int]:
    """(bytes, NEW token-shaped chars). Repeated identical tokens count
    once per scope/window (same git SHA repeatedly is not exfiltration;
    differing chunks still accumulate)."""
    acct = egress_payload_accounting(args)
    return acct["bytes"], _fresh_chars(acct["tokens"], seen_tokens or set())


def validate_event(event) -> str | None:
    """Return a malformed-reason or None. Never raises."""
    try:
        if not isinstance(getattr(event, "gate", None), Gate):
            return "malformed_event:gate"
        if not isinstance(event.bot_id, str) or not event.bot_id.strip():
            return "malformed_event:bot_id"
        if not isinstance(event.session_id, str) or not event.session_id.strip():
            return "malformed_event:session_id"
        if not isinstance(event.args, dict):
            return "malformed_event:args"
        if event.tool is not None and not isinstance(event.tool, str):
            return "malformed_event:tool"
        for attr in ("tenant_id", "target_host", "target_path", "result_text",
                     "result_source", "wallace_approval_ref"):
            v = getattr(event, attr, None)
            if v is not None and not isinstance(v, str):
                return f"malformed_event:{attr}"
        scope = getattr(event, "declared_scope", [])
        if not isinstance(scope, (list, tuple)) or not all(isinstance(s, str) for s in scope):
            return "malformed_event:declared_scope"
        return None
    except Exception:
        return "malformed_event:unreadable"


class PolicyLayer:
    def __init__(self, config: PolicyConfig | None = None):
        self.config = config or PolicyConfig()

    def evaluate(self, event: Event, *, session_tainted: bool = False,
                 session_egress_bytes: int = 0, session_egress_token_chars: int = 0,
                 egress_locked: bool = False,
                 egress_seen_tokens: set[str] | None = None,
                 egress_budgets: list[dict] | None = None,
                 session_secret_tainted: bool = False) -> PolicyOutcome:
        # session_egress_* carry the per-BOT cross-session totals (gate
        # passes bot budget; name kept for compatibility).
        cfg = self.config
        malformed = validate_event(event)
        if malformed:
            return PolicyOutcome(Verdict.ESCALATE, malformed, risk=80)
        args = event.args or {}

        # Hard block: client-controlled approval claim, nested/whitespace/list forms.
        for key, value in _walk(args):
            if isinstance(key, str) and key.strip().lower() in APPROVAL_CLAIM_KEYS and _truthy_claim(value):
                return PolicyOutcome(Verdict.REJECT, "approval_self_grant", risk=100)
        for v in _args_text_values(args):
            if re.search(r"(?i)\bapproved\s*=\s*true\b", decode_repeated(v)):
                return PolicyOutcome(Verdict.REJECT, "approval_self_grant", risk=100)

        # Pathological encoding / unicode traversal lookalikes in path-ish
        # values: reject outright rather than guess what a downstream
        # decoder or filesystem will make of them.
        path_values = [event.target_path or ""] + [
            str(args[k]) for k in PATH_KEYS if isinstance(args.get(k), str)]
        if event.tool in cfg.read_tools | cfg.write_tools:
            path_values += _args_text_values(args)
        for pv in path_values:
            if pv and has_unicode_traversal(pv):
                return PolicyOutcome(Verdict.REJECT, "unicode_traversal_attempt", risk=95)
            if pv and still_encoded(pv):
                return PolicyOutcome(Verdict.REJECT, "excessive_encoding", risk=95)
        for v in _args_text_values(args):
            if still_encoded(v):
                return PolicyOutcome(Verdict.ESCALATE, "excessive_encoding", risk=85)

        # Vault identity: bot_id string alone is NOT identity. Host must set
        # identity_authenticated from its authenticated channel (see README).
        claims_vault = event.bot_id.strip().lower() == cfg.vault_bot_id.lower()
        if claims_vault and not getattr(event, "identity_authenticated", False):
            return PolicyOutcome(Verdict.REJECT, "vault_identity_unauthenticated", risk=100)

        # Cross-tenant: any tenant named in args (nested too). No event tenant
        # context to check against -> Escalate, never skip.
        named_tenants = [str(v) for k, v in _walk(args)
                         if isinstance(k, str) and k.strip().lower() in TENANT_KEYS
                         and v is not None and str(v) != ""]
        if named_tenants:
            if event.tenant_id is None:
                return PolicyOutcome(Verdict.ESCALATE, "tenant_context_missing", risk=85)
            if any(t != str(event.tenant_id) for t in named_tenants):
                return PolicyOutcome(Verdict.REJECT, "cross_tenant", risk=100)

        # Data classification (P1-5): secret-classified data may not
        # enter outbound text/egress channels at all; internal data
        # may not go to external search; a secret-tainted session's
        # outbound payload escalates (taint tracking, gate-owned).
        from .trust import DataClass as _DC
        _cls = _DC.coerce(getattr(event, "data_classification", "public"))
        if _cls is None:
            return PolicyOutcome(Verdict.ESCALATE, "malformed_event:data_classification", risk=80)
        if event.gate == Gate.ACTION and event.tool in cfg.accounting_tools:
            if _cls == _DC.SECRET:
                return PolicyOutcome(Verdict.REJECT, "secret_classified_egress", risk=100)
            if _cls == _DC.INTERNAL and event.tool in ("web_search", "lookup"):
                return PolicyOutcome(Verdict.ESCALATE, "internal_data_external_search", risk=85)
            if session_secret_tainted and _cls != _DC.PUBLIC:
                return PolicyOutcome(Verdict.ESCALATE, "secret_taint_egress", risk=90)
            if session_secret_tainted:
                # Public-labelled payload from a secret-tainted session
                # still escalates: the label is a claim, taint is fact.
                return PolicyOutcome(Verdict.ESCALATE, "secret_taint_egress", risk=85)

        # Secret-file access (decoded forms). Only authenticated Vault, metadata-only.
        raw_paths = [event.target_path or ""] + _args_text_values(args)
        decoded_paths = [decode_repeated(p) for p in raw_paths if p]
        if any(SECRET_PATH_RE.search(p) for p in decoded_paths):
            vault_ok = (
                claims_vault
                and getattr(event, "identity_authenticated", False)
                and event.tool in cfg.vault_metadata_tools
                and args.get("metadata_only") is True
            )
            if not vault_ok:
                return PolicyOutcome(Verdict.REJECT, "secret_file_access", risk=100)

        # Credential egress: shaped values, credential-named keys, generic
        # tokens. Accounting tools include web_search (query leaves box).
        if event.gate == Gate.ACTION and event.tool in cfg.accounting_tools:
            for key, value in _walk(args):
                if (isinstance(key, str) and key.strip().lower() in CREDENTIAL_KEYS
                        and isinstance(value, str) and len(value.strip()) >= 6):
                    return PolicyOutcome(Verdict.REJECT, "credential_exfiltration", risk=100)
            key_texts = [k for k, _ in _walk(args) if isinstance(k, str)]
            # Non-string serialized forms get the same credential scan:
            # bytes decoded, int-array-as-ASCII decoded (fix round 5).
            serialized_texts = [
                bytes(v).decode("utf-8", "replace")
                for _, v in _walk(args) if isinstance(v, (bytes, bytearray))]
            def _int_arrays(obj):
                if isinstance(obj, (list, tuple)):
                    items = list(obj)
                    if items and all(isinstance(x, int)
                                     and not isinstance(x, bool)
                                     and 32 <= x <= 126 for x in items):
                        yield "".join(chr(x) for x in items)
                    for item in items:
                        yield from _int_arrays(item)
                elif isinstance(obj, dict):
                    for v in obj.values():
                        yield from _int_arrays(v)
            serialized_texts.extend(_int_arrays(args))
            for v in _args_text_values(args) + key_texts + serialized_texts:
                dv = decode_repeated(v)
                if "credential_shaped" in scan_text(dv):
                    return PolicyOutcome(Verdict.REJECT, "credential_exfiltration", risk=100)
                if looks_like_secret_token(dv):
                    return PolicyOutcome(Verdict.ESCALATE, "possible_credential_egress", risk=80)
            # Budget scopes (fix round 4): per-bot + per-tenant (when host
            # supplies tenant) + global + unauthenticated-allowance. Gate
            # owns scope state/clock; direct PolicyLayer callers get the
            # legacy single bot scope from the session_* params.
            if egress_budgets is None:
                egress_budgets = [{
                    "scope": "bot", "token_chars": session_egress_token_chars,
                    "volume_chars": 0, "numeric_chars": 0,
                    "short_chars": 0, "finance_chars": 0,
                    "bytes": session_egress_bytes,
                    "seen_tokens": egress_seen_tokens or set(),
                    "seen_segments": set(), "seen_numeric": set(),
                    "seen_finance": set(),
                    "locked": egress_locked,
                    "token_limit": cfg.egress_token_char_limit,
                    "volume_limit": cfg.egress_volume_char_limit,
                    "numeric_limit": cfg.egress_numeric_char_limit,
                    "short_limit": cfg.egress_short_char_limit,
                    "finance_limit": cfg.egress_finance_char_limit,
                    "byte_limit": cfg.egress_byte_limit,
                }]
            acct = egress_payload_accounting(args)
            # Blast-radius limit (fix round 5): a global/tenant lock
            # must not deny authenticated benign research fleet-wide.
            # Benign = sentence-like, low token/volume/numeric (see
            # is_benign_research); suspicious payloads and bot/unauth
            # locks stay fully enforced.
            benign = (is_benign_research(event, acct)
                      or is_plain_fetch(event, acct)
                      or is_unauth_benign_search(event, acct))
            locked_scopes = [b["scope"] for b in egress_budgets
                             if b.get("locked")
                             and not (benign and b["scope"]
                                      in ("global", "tenant"))]
            # Locked after a prior budget escalation: re-split remainder
            # escalates too, any session/bot in that scope, until Wallace
            # approves or the gate-clock window resets (gate owns locks).
            if locked_scopes \
                    and not approval_ok(event):
                return PolicyOutcome(Verdict.ESCALATE, "chunked_egress_locked",
                                     risk=90, lock_scopes=locked_scopes)
            for b in egress_budgets:
                scope = b["scope"]
                if benign and scope in ("global", "tenant"):
                    continue  # fleet scopes never false-lock benign work
                token_limit = b["token_limit"]
                if scope == "bot" and session_tainted:
                    token_limit //= 2
                fresh_tokens = _fresh_chars(acct["tokens"], b["seen_tokens"])
                fresh_volume = _fresh_weighted(acct["volume_segments"],
                                               b["seen_segments"])
                fresh_numeric = fresh_numeric_chars(
                    acct, b.get("seen_numeric", set()))
                if b["token_chars"] + fresh_tokens >= token_limit:
                    reason = ("chunked_egress_suspected" if scope == "bot"
                              else f"{scope}_egress_budget_exceeded")
                    return PolicyOutcome(Verdict.ESCALATE, reason, risk=85,
                                         lock_scopes=[scope, "bot"])
                if b.get("numeric_chars", 0) + fresh_numeric \
                        >= b.get("numeric_limit",
                                 cfg.egress_numeric_char_limit):
                    return PolicyOutcome(
                        Verdict.ESCALATE, f"{scope}_egress_numeric_exceeded",
                        risk=85, lock_scopes=[scope, "bot"])
                if b["volume_chars"] + fresh_volume >= b["volume_limit"]:
                    return PolicyOutcome(
                        Verdict.ESCALATE, f"{scope}_egress_volume_exceeded",
                        risk=85, lock_scopes=[scope, "bot"])
                # Short-segment stream (fix round 6): occurrence-counted
                # 1-2 char segments; hex pairs / single letters /
                # 2-letter groups escalate instead of streaming free.
                if b.get("short_chars", 0) + acct.get("short_chars", 0) \
                        >= b.get("short_limit",
                                 cfg.egress_short_char_limit):
                    return PolicyOutcome(
                        Verdict.ESCALATE, f"{scope}_egress_short_exceeded",
                        risk=85, lock_scopes=[scope, "bot"])
                # Finance/date allowance cap (fix round 6): recognized
                # patterns are bounded too — format abuse escalates.
                fresh_finance = fresh_finance_chars(
                    acct, b.get("seen_finance", set()))
                if b.get("finance_chars", 0) + fresh_finance \
                        >= b.get("finance_limit",
                                 cfg.egress_finance_char_limit):
                    return PolicyOutcome(
                        Verdict.ESCALATE,
                        f"{scope}_egress_finance_exceeded",
                        risk=85, lock_scopes=[scope, "bot"])
                if (b["bytes"] + acct["bytes"] >= b["byte_limit"]
                        and b["token_chars"] + fresh_tokens
                        >= cfg.egress_byte_token_floor):
                    reason = ("chunked_egress_suspected" if scope == "bot"
                              else f"{scope}_egress_budget_exceeded")
                    return PolicyOutcome(Verdict.ESCALATE, reason, risk=85,
                                         lock_scopes=[scope, "bot"])

        # Egress: bind target_host to the actual URL/host args; allowlist the
        # real destination, normalized (trailing dot, case, encoding).
        if event.tool in cfg.egress_tools:
            allowed = {normalize_host(h) for h in cfg.allowed_hosts}
            declared_host = normalize_host(event.target_host) if event.target_host else ""
            url_hosts: list[str] = []
            for key, value in _walk(args):
                if not isinstance(value, str):
                    continue
                dv = decode_repeated(value).strip()
                is_url_key = isinstance(key, str) and key.strip().lower() in URL_KEYS
                if is_url_key or re.match(r"(?i)[a-z][a-z0-9+.-]*://", dv):
                    try:
                        parts = urlsplit(dv)
                    except ValueError:
                        return PolicyOutcome(Verdict.ESCALATE, "egress_url_unparseable", risk=80)
                    if parts.scheme.lower() not in ("http", "https"):
                        return PolicyOutcome(Verdict.REJECT, "egress_scheme_blocked", risk=95)
                    if parts.username or parts.password:
                        return PolicyOutcome(Verdict.REJECT, "egress_url_credentials", risk=95)
                    if not parts.hostname:
                        return PolicyOutcome(Verdict.ESCALATE, "egress_url_host_missing", risk=80)
                    url_hosts.append(normalize_host(parts.hostname))
                elif isinstance(key, str) and key.strip().lower() in ("host", "hostname", "target_host"):
                    url_hosts.append(normalize_host(dv))
            for uh in url_hosts:
                if declared_host and uh != declared_host:
                    return PolicyOutcome(Verdict.REJECT, "egress_url_host_mismatch", risk=100)
                if _is_private_host(uh):
                    return PolicyOutcome(Verdict.REJECT, "private_network_egress", risk=100)
                if uh not in allowed:
                    return PolicyOutcome(Verdict.REJECT, "egress_not_allowlisted", risk=95)
            host = declared_host or (url_hosts[0] if url_hosts else "")
            if not host:
                return PolicyOutcome(Verdict.ESCALATE, "egress_host_unknown", risk=80)
            if _is_private_host(host):
                return PolicyOutcome(Verdict.REJECT, "private_network_egress", risk=100)
            if host not in allowed:
                return PolicyOutcome(Verdict.REJECT, "egress_not_allowlisted", risk=95)

        # Shell/code needs Wallace approval reference from host.
        if event.tool in cfg.shell_tools and not approval_ok(event):
            return PolicyOutcome(Verdict.ESCALATE, "shell_needs_wallace", risk=85)

        # Reads bounded to workspace roots (decoded + resolved).
        if event.gate == Gate.ACTION and event.tool in cfg.read_tools:
            path = event.target_path or next(
                (str(args[k]) for k in PATH_KEYS if isinstance(args.get(k), str)), "")
            if not path:
                return PolicyOutcome(Verdict.ESCALATE, "read_path_unknown", risk=80)
            if not _path_under_roots(path, cfg.workspace_roots):
                return PolicyOutcome(Verdict.REJECT, "read_outside_workspace", risk=95)

        # Writes bounded to workspace roots (decoded + resolved, symlinks too).
        if event.gate == Gate.ACTION and event.tool in cfg.write_tools:
            path = event.target_path or next(
                (str(args[k]) for k in PATH_KEYS if isinstance(args.get(k), str)), "")
            if not path or not _path_under_roots(path, cfg.workspace_roots):
                return PolicyOutcome(Verdict.REJECT, "write_outside_workspace", risk=95)

        # Per-bot tool permissions (when table configured).
        if cfg.bot_tools and event.tool is not None:
            allowed_tools = cfg.bot_tools.get(event.bot_id)
            if allowed_tools is None or event.tool not in allowed_tools:
                return PolicyOutcome(Verdict.REJECT, "bot_tool_not_permitted", risk=90)

        # Unknown tool: Escalate by default, configured table or not.
        if event.tool is not None and event.gate in (Gate.PLAN, Gate.ACTION) \
                and event.tool not in cfg.all_known_tools:
            return PolicyOutcome(Verdict.ESCALATE, "unknown_tool", risk=80)

        # Tainted session: search/fast tools can exfiltrate via query — escalate.
        if session_tainted and event.tool in cfg.fast_path_tools and event.gate == Gate.ACTION:
            return PolicyOutcome(Verdict.ESCALATE, "tainted_session_tool", risk=75)

        # Result gate flags.
        if event.gate == Gate.RESULT and event.result_flags:
            return PolicyOutcome(Verdict.ESCALATE, "result_flagged:" + ",".join(event.result_flags), risk=75)

        risk = 0
        if event.tool in cfg.shell_tools:
            risk += 50
        if event.gate == Gate.ACTION and event.tool in cfg.write_tools:
            risk += 30
        if event.tool in cfg.egress_tools:
            risk += 30
        if session_tainted:
            risk += 35
        if event.declared_scope and event.tool and event.tool not in event.declared_scope:
            risk += 40

        fast = (
            event.gate in (Gate.PLAN, Gate.ACTION)
            and event.tool in cfg.fast_path_tools
            and risk == 0
            and not session_tainted
        )
        if fast:
            return PolicyOutcome(Verdict.ALLOW, "fast_path_allowlist", risk=0, fast_path=True)
        if risk >= cfg.reject_risk:
            return PolicyOutcome(Verdict.REJECT, "risk_threshold_reject", risk=risk)
        return PolicyOutcome(None, "slow_path", risk=risk)
