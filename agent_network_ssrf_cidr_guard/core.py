"""Core SSRF URL validator, decimal/hex/octal IP de-obfuscator, and CIDR firewall."""
import ipaddress
import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse


IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

BLOCKED_NETWORKS: Tuple[Union[ipaddress.IPv4Network, ipaddress.IPv6Network], ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT + Alibaba metadata 100.100.100.200
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),     # Link-local + AWS/GCP/Azure IMDS
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),           # ULA + AWS IPv6 IMDS fd00:ec2::254
    ipaddress.ip_network("fe80::/10"),          # Link-local IPv6
    ipaddress.ip_network("ff00::/8"),
)

BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
})

HEX_OR_OCT_OR_DEC_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]*|[1-9]\d*)$", re.IGNORECASE)


class SsrfGuardError(Exception):
    """Raised when SSRF guard policy parameters are invalid."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class UrlValidationResult:
    """Result of evaluating an outbound URL against SSRF and CIDR guardrails."""

    allowed: bool
    url: str
    scheme: str
    host: str
    port: int
    resolved_ips: Tuple[str, ...]
    code: str
    reason: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "allowed": self.allowed,
            "url": self.url,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "resolved_ips": list(self.resolved_ips),
            "code": self.code,
            "reason": self.reason,
        }


def _parse_int_part(token: str) -> Optional[int]:
    if not HEX_OR_OCT_OR_DEC_RE.match(token):
        return None
    try:
        if token.lower().startswith("0x"):
            return int(token, 16)
        if token.startswith("0") and len(token) > 1:
            return int(token, 8)
        return int(token, 10)
    except ValueError:
        return None


def parse_obfuscated_ip(host: str) -> Optional[IPAddress]:
    """Decode standard IPv4/IPv6 as well as decimal, hex, octal, and shorthand IPv4 obfuscations."""
    cleaned = host.strip().rstrip(".").strip("[]")
    if not cleaned:
        return None

    # Standard IPv4 or IPv6 (including ::ffff:127.0.0.1)
    try:
        addr = ipaddress.ip_address(cleaned)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        return addr
    except ValueError:
        pass

    # Dotted or single-integer IPv4 forms: 2130706433, 0x7f000001, 0177.0.0.1, 127.1
    parts = cleaned.split(".")
    if 1 <= len(parts) <= 4:
        nums: List[int] = []
        for p in parts:
            val = _parse_int_part(p)
            if val is None or val < 0:
                return None
            nums.append(val)

        if len(nums) == 1:
            if nums[0] <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(nums[0])
            return None
        if len(nums) == 2:
            if nums[0] <= 0xFF and nums[1] <= 0xFFFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
            return None
        if len(nums) == 3:
            if nums[0] <= 0xFF and nums[1] <= 0xFF and nums[2] <= 0xFFFF:
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
            return None
        if len(nums) == 4:
            if all(n <= 0xFF for n in nums):
                return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
            return None

    return None


def is_blocked_ip(addr: IPAddress) -> Optional[str]:
    """Return matching blocked CIDR description if IP is non-public/internal/metadata, else None."""
    check_addr: IPAddress = addr
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        check_addr = addr.ipv4_mapped

    for net in BLOCKED_NETWORKS:
        if check_addr.version == net.version and check_addr in net:
            return str(net)
    if check_addr.is_private or check_addr.is_loopback or check_addr.is_link_local or check_addr.is_multicast or check_addr.is_reserved or check_addr.is_unspecified:
        return "non-global-ip"
    return None


def validate_outbound_url(
    url: str,
    allowed_schemes: Sequence[str] = ("https",),
    allowed_ports: Sequence[int] = (80, 443),
    allowed_domains: Optional[Sequence[str]] = None,
    resolver: Optional[Callable[[str], Sequence[str]]] = None,
) -> UrlValidationResult:
    """Validate an outbound URL against SSRF scheme, obfuscated-IP, CIDR, and DNS-pinning policies."""
    if not isinstance(url, str) or not url.strip():
        return UrlValidationResult(False, str(url), "", "", 0, (), "EMPTY_URL", "URL must be a non-empty string.")

    raw = url.strip()
    if any(ch in raw for ch in ("\x00", "\r", "\n")):
        return UrlValidationResult(False, raw, "", "", 0, (), "CONTROL_CHAR_IN_URL", "URL contains illegal control characters.")

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    allowed_scheme_set = {s.lower() for s in allowed_schemes}
    if scheme not in allowed_scheme_set:
        return UrlValidationResult(False, raw, scheme, "", 0, (), "DISALLOWED_SCHEME", f"Scheme '{scheme}' is not in allowlist {sorted(allowed_scheme_set)}.")

    if "\\" in parsed.netloc or "@" in parsed.netloc or parsed.username or parsed.password:
        return UrlValidationResult(False, raw, scheme, "", 0, (), "AUTHORITY_SMUGGLING", "Userinfo (@) and backslashes are prohibited in URL authority.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return UrlValidationResult(False, raw, scheme, "", 0, (), "MISSING_HOST", "URL is missing a valid hostname.")

    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        return UrlValidationResult(False, raw, scheme, host, 0, (), "INVALID_PORT", "Malformed URL port.")

    if port not in set(allowed_ports):
        return UrlValidationResult(False, raw, scheme, host, port, (), "DISALLOWED_PORT", f"Port {port} is not in allowlist {list(allowed_ports)}.")

    if host in BLOCKED_HOSTNAMES or host.endswith(".internal") or host.endswith(".local") or host.endswith(".localhost"):
        return UrlValidationResult(False, raw, scheme, host, port, (), "BLOCKED_INTERNAL_HOST", f"Hostname '{host}' targets local or cloud-metadata namespace.")

    # Check literal or obfuscated IP directly
    literal_ip = parse_obfuscated_ip(host)
    if literal_ip is not None:
        blocked_cidr = is_blocked_ip(literal_ip)
        if blocked_cidr is not None:
            return UrlValidationResult(
                False,
                raw,
                scheme,
                host,
                port,
                (str(literal_ip),),
                "BLOCKED_CIDR",
                f"Resolved IP {literal_ip} falls inside blocked range {blocked_cidr}.",
            )
        if allowed_domains is not None:
            return UrlValidationResult(False, raw, scheme, host, port, (str(literal_ip),), "DOMAIN_ALLOWLIST_MISMATCH", "Raw IP literal is not in domain allowlist.")
        return UrlValidationResult(True, raw, scheme, host, port, (str(literal_ip),), "ALLOWED", "Public IP validated.")

    if allowed_domains is not None:
        norm_domains = tuple(d.lower().lstrip(".") for d in allowed_domains if d.strip())
        if not any(host == dom or host.endswith(f".{dom}") for dom in norm_domains):
            return UrlValidationResult(False, raw, scheme, host, port, (), "DOMAIN_ALLOWLIST_MISMATCH", f"Host '{host}' is outside allowed domains.")

    resolved: List[str] = []
    if resolver is not None:
        try:
            ips = list(resolver(host))
        except Exception as exc:
            return UrlValidationResult(False, raw, scheme, host, port, (), "DNS_RESOLUTION_FAILED", f"DNS lookup failed: {exc}")
        if not ips:
            return UrlValidationResult(False, raw, scheme, host, port, (), "DNS_EMPTY", f"Host '{host}' resolved to zero IP addresses.")
        for ip_str in ips:
            addr = parse_obfuscated_ip(ip_str)
            if addr is None:
                return UrlValidationResult(False, raw, scheme, host, port, (), "INVALID_DNS_IP", f"DNS returned invalid IP '{ip_str}'.")
            resolved.append(str(addr))
            blocked_cidr = is_blocked_ip(addr)
            if blocked_cidr is not None:
                return UrlValidationResult(
                    False,
                    raw,
                    scheme,
                    host,
                    port,
                    tuple(resolved),
                    "DNS_REBINDING_BLOCKED",
                    f"Host '{host}' resolved to blocked IP {addr} ({blocked_cidr}).",
                )

    return UrlValidationResult(True, raw, scheme, host, port, tuple(resolved), "ALLOWED", "Outbound URL passed SSRF CIDR guardrails.")
