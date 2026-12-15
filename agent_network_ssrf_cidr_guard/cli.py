"""CLI entrypoint for agent-network-ssrf-cidr-guard."""
import argparse
import json
import sys
from typing import List, Optional

from .core import validate_outbound_url


DEMO_URLS = [
    "https://api.github.com/repos/openai/openai-python",
    "http://169.254.169.254/latest/meta-data/",
    "http://2130706433/admin",
    "http://0x7f.0.0.1:8080/internal",
    "https://[fd00:ec2::254]/latest/api/token",
    "https://good.example.com@127.0.0.1/steal",
    "file:///etc/passwd",
]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-network-ssrf-cidr-guard",
        description="Validate outbound agent URLs against SSRF CIDR blocks, cloud metadata IPs, and IP obfuscations.",
    )
    parser.add_argument("--url", action="append", default=[], help="URL to validate (repeatable)")
    parser.add_argument("--allow-http", action="store_true", help="Allow plain http:// in addition to https://")
    parser.add_argument("--allow-domain", action="append", default=None, help="Restrict targets to specific domain suffixes")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if any URL is blocked")
    parser.add_argument("--demo", action="store_true", help="Validate built-in SSRF test URLs")
    args = parser.parse_args(argv)

    urls = args.url if args.url else DEMO_URLS
    schemes = ("https", "http") if args.allow_http else ("https",)
    results = [
        validate_outbound_url(u, allowed_schemes=schemes, allowed_domains=args.allow_domain).to_dict()
        for u in urls
    ]
    print(json.dumps({"results": results}, indent=2))
    if args.strict and any(not r["allowed"] for r in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
