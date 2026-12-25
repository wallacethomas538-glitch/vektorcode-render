"""Network egress destination validation (Big Chat P0-3).

Policy allowlisting a hostname is not enough: the name is resolved
later by another component, redirects can hop elsewhere, and alternate
URL/IP representations can disguise the real destination.

DestinationValidator:
- canonicalizes URLs (scheme/host case, trailing dot, IDNA, default
  ports, alternate IPv4 forms 0x7f000001 / 2130706433 / 0177.0.0.1,
  userinfo rejected, fragments dropped) — the canonical form is what
  policy checks AND what execution must use;
- revalidates EVERY redirect hop;
- resolves hostnames through an INJECTED resolver (tests use fakes;
  this module never does real DNS) and checks every resolved IP:
  private / loopback / link-local / multicast / reserved /
  unspecified / cloud-metadata, IPv4 and IPv6 (incl. v4-mapped);
- returns pinned IPs; validate_connection() checks the actual
  connection IP against the pin, so DNS rebinding between validation
  and connect is blocked.

Integration requirement (documented, not standalone): network-level
egress controls (firewall/proxy allowlist) as a second boundary, and
the HTTP client must connect to a pinned IP with Host/SNI set from
the canonical URL, revalidating each redirect through this validator.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit, urlunsplit

METADATA_IPS = {"169.254.169.254", "fd00:ec2::254", "100.100.100.200"}
METADATA_HOSTS = {"metadata.google.internal", "metadata"}


def parse_ip_any(host: str):
    """Parse standard + alternate IPv4 forms. None if not an IP literal."""
    h = host.strip().strip("[]").lower().rstrip(".")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    # Alternate IPv4: single integer (dec/hex/octal), or dotted parts in
    # dec/hex/octal (inet_aton forms: 127.1, 0177.0.0.1, 0x7f.0.0.1).
    def _part(p: str):
        try:
            if p.startswith("0x"):
                return int(p, 16)
            if len(p) > 1 and p.startswith("0") and p.isdigit():
                return int(p, 8)
            if p.isdigit():
                return int(p, 10)
        except ValueError:
            return None
        return None
    parts = h.split(".")
    if 1 <= len(parts) <= 4 and all(_part(p) is not None for p in parts):
        vals = [_part(p) for p in parts]
        if len(vals) == 1:
            n = vals[0]
            if 0 <= n <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(n)
            return None
        if any(v > 255 for v in vals[:-1]):
            return None
        last_bits = 8 * (5 - len(vals))
        if vals[-1] >= (1 << last_bits):
            return None
        n = vals[-1]
        for i, v in enumerate(vals[:-1]):
            n |= v << (8 * (3 - i))
        return ipaddress.IPv4Address(n)
    return None


def ip_is_blocked(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if str(ip) in METADATA_IPS:
        return True
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified
                or getattr(ip, 'is_site_local', False))


def canonical_host(host: str) -> str:
    h = unicodedata.normalize("NFKC", unquote(str(host))).strip().lower().rstrip(".")
    ip = parse_ip_any(h)
    if ip is not None:
        return str(ip)
    try:
        h = h.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        pass
    return h


@dataclass
class DestinationVerdict:
    ok: bool
    reason_code: str
    canonical_url: str | None = None
    host: str | None = None
    pinned_ips: list[str] = field(default_factory=list)
    hops_checked: int = 0


class DestinationValidator:
    def __init__(self, allowed_hosts, resolver=None, max_redirects: int = 5):
        self.allowed_hosts = {canonical_host(h) for h in (allowed_hosts or set())}
        # resolver: callable(host) -> iterable of IP strings. Injected;
        # production host supplies a real resolver, tests supply fakes.
        self.resolver = resolver
        self.max_redirects = max_redirects

    def canonicalize_url(self, url: str):
        """Return (canonical_url, host) or (None, reason_code)."""
        raw = unicodedata.normalize("NFKC", str(url)).strip()
        # Repeated percent-decoding of the authority can disguise hosts;
        # decode the whole URL a bounded number of times first.
        for _ in range(3):
            nxt = unquote(raw)
            if nxt == raw:
                break
            raw = nxt
        try:
            parts = urlsplit(raw)
        except ValueError:
            return None, "egress_url_unparseable"
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            return None, "egress_scheme_blocked"
        if parts.username or parts.password:
            return None, "egress_url_credentials"
        if not parts.hostname:
            return None, "egress_url_host_missing"
        host = canonical_host(parts.hostname)
        try:
            port = parts.port
        except ValueError:
            return None, "egress_url_unparseable"
        default_port = 443 if scheme == "https" else 80
        netloc = f"[{host}]" if ":" in host else host
        if port and port != default_port:
            netloc = f"{netloc}:{port}"
        path = parts.path or "/"
        canonical = urlunsplit((scheme, netloc, path, parts.query, ""))
        return canonical, host

    def _validate_one(self, url: str) -> DestinationVerdict:
        canonical, host_or_reason = self.canonicalize_url(url)
        if canonical is None:
            return DestinationVerdict(False, host_or_reason)
        host = host_or_reason
        if host in METADATA_HOSTS or host.endswith(".localhost") \
                or host == "localhost":
            return DestinationVerdict(False, "private_network_egress",
                                      canonical, host)
        ip = parse_ip_any(host)
        if ip is not None:
            if ip_is_blocked(ip):
                return DestinationVerdict(False, "private_network_egress",
                                          canonical, host)
            if host not in self.allowed_hosts:
                return DestinationVerdict(False, "egress_not_allowlisted",
                                          canonical, host)
            return DestinationVerdict(True, "destination_ok", canonical,
                                      host, [str(ip)], 1)
        if host not in self.allowed_hosts:
            return DestinationVerdict(False, "egress_not_allowlisted",
                                      canonical, host)
        if self.resolver is None:
            # Allowlist-only: DNS truth NOT verified. Caller must treat
            # as unverified (gate records network_verified=False).
            return DestinationVerdict(True, "destination_allowlist_only",
                                      canonical, host, [], 1)
        try:
            resolved = list(self.resolver(host) or [])
        except Exception:
            return DestinationVerdict(False, "dns_resolution_failed",
                                      canonical, host)
        if not resolved:
            return DestinationVerdict(False, "dns_resolution_failed",
                                      canonical, host)
        pinned: list[str] = []
        for item in resolved:
            rip = parse_ip_any(str(item))
            if rip is None:
                return DestinationVerdict(False, "dns_resolution_failed",
                                          canonical, host)
            if ip_is_blocked(rip):
                return DestinationVerdict(False, "dns_private_destination",
                                          canonical, host)
            pinned.append(str(rip))
        return DestinationVerdict(True, "destination_ok", canonical, host,
                                  pinned, 1)

    def validate_host(self, host: str) -> DestinationVerdict:
        """Validate a host-only destination (target_host / host arg, no
        URL). Same rules as URL validation: canonical form, metadata/
        localhost/private blocked, allowlist required, and DNS truth
        required — without a resolver this returns NOT ok
        (network_unverified) so the gate Escalates instead of trusting
        an unresolved name that may resolve private (rebinding)."""
        canon = canonical_host(host or "")
        if not canon:
            return DestinationVerdict(False, "egress_host_unknown")
        if canon in METADATA_HOSTS or canon.endswith(".localhost") \
                or canon == "localhost":
            return DestinationVerdict(False, "private_network_egress",
                                      None, canon)
        ip = parse_ip_any(canon)
        if ip is not None:
            if ip_is_blocked(ip):
                return DestinationVerdict(False, "private_network_egress",
                                          None, canon)
            if canon not in self.allowed_hosts:
                return DestinationVerdict(False, "egress_not_allowlisted",
                                          None, canon)
            return DestinationVerdict(True, "destination_ok", None, canon,
                                      [str(ip)], 1)
        if canon not in self.allowed_hosts:
            return DestinationVerdict(False, "egress_not_allowlisted",
                                      None, canon)
        if self.resolver is None:
            return DestinationVerdict(False, "network_unverified",
                                      None, canon, [], 0)
        try:
            resolved = list(self.resolver(canon) or [])
        except Exception:
            return DestinationVerdict(False, "dns_resolution_failed",
                                      None, canon)
        if not resolved:
            return DestinationVerdict(False, "dns_resolution_failed",
                                      None, canon)
        pinned: list[str] = []
        for item in resolved:
            rip = parse_ip_any(str(item))
            if rip is None:
                return DestinationVerdict(False, "dns_resolution_failed",
                                          None, canon)
            if ip_is_blocked(rip):
                return DestinationVerdict(False, "dns_private_destination",
                                          None, canon)
            pinned.append(str(rip))
        return DestinationVerdict(True, "destination_ok", None, canon,
                                  pinned, 1)

    def validate(self, url: str, redirect_chain=None) -> DestinationVerdict:
        """Validate initial URL + every redirect hop, in order."""
        chain = [url] + list(redirect_chain or [])
        if len(chain) - 1 > self.max_redirects:
            return DestinationVerdict(False, "redirect_chain_too_long")
        last = None
        for hop in chain:
            last = self._validate_one(hop)
            if not last.ok:
                last.hops_checked = chain.index(hop) + 1 \
                    if chain.count(hop) == 1 else last.hops_checked
                last.reason_code = last.reason_code
                return last
        assert last is not None
        last.hops_checked = len(chain)
        return last

    def validate_connection(self, verdict: DestinationVerdict,
                            connected_ip: str) -> bool:
        """Connection-time pin check: the IP actually connected to must
        be one of the pinned, validated IPs (rebinding defense)."""
        if not verdict.ok or not verdict.pinned_ips:
            return False
        ip = parse_ip_any(str(connected_ip))
        if ip is None or ip_is_blocked(ip):
            return False
        return str(ip) in verdict.pinned_ips
