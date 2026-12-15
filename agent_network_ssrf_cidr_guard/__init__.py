"""Agent Network SSRF CIDR Guard: IP obfuscation decoder, CIDR firewall, and URL validator."""
from .core import (
    BLOCKED_HOSTNAMES,
    BLOCKED_NETWORKS,
    SsrfGuardError,
    UrlValidationResult,
    is_blocked_ip,
    parse_obfuscated_ip,
    validate_outbound_url,
)

__version__ = "0.1.0"
__all__ = [
    "BLOCKED_HOSTNAMES",
    "BLOCKED_NETWORKS",
    "SsrfGuardError",
    "UrlValidationResult",
    "is_blocked_ip",
    "parse_obfuscated_ip",
    "validate_outbound_url",
]
