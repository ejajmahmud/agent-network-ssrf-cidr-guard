"""Unit tests for agent_network_ssrf_cidr_guard."""
import io
import json
import unittest
from contextlib import redirect_stdout

from agent_network_ssrf_cidr_guard import parse_obfuscated_ip, validate_outbound_url
from agent_network_ssrf_cidr_guard.cli import main


class TestAgentNetworkSsrfCidrGuard(unittest.TestCase):
    def test_allows_public_https_and_public_ip(self) -> None:
        res = validate_outbound_url("https://api.github.com/users/octocat", allowed_domains=["github.com"])
        self.assertTrue(res.allowed)
        self.assertEqual(res.code, "ALLOWED")

        pub_ip = validate_outbound_url("https://93.184.216.34/data")
        self.assertTrue(pub_ip.allowed)

    def test_blocks_obfuscated_ips_and_cloud_metadata(self) -> None:
        blocked_urls = [
            "http://2130706433/",                  # decimal 127.0.0.1
            "http://0x7f000001/",                  # hex 127.0.0.1
            "http://0177.0.0.1/",                  # octal 127.0.0.1
            "http://127.1/",                       # shorthand 127.0.0.1
            "http://[::ffff:169.254.169.254]/",    # IPv4-mapped IMDS
            "http://[fd00:ec2::254]/latest/",      # AWS IPv6 IMDS
            "http://metadata.google.internal/",    # GCP IMDS hostname
            "http://100.100.100.200/latest/",      # Alibaba IMDS
        ]
        for u in blocked_urls:
            res = validate_outbound_url(u, allowed_schemes=("https", "http"))
            self.assertFalse(res.allowed, f"Expected block for {u}")

        self.assertEqual(str(parse_obfuscated_ip("0x7f000001")), "127.0.0.1")

    def test_blocks_scheme_userinfo_port_and_dns_rebinding(self) -> None:
        self.assertEqual(validate_outbound_url("file:///etc/passwd").code, "DISALLOWED_SCHEME")
        self.assertEqual(validate_outbound_url("https://ok.com@127.0.0.1/").code, "AUTHORITY_SMUGGLING")
        self.assertEqual(validate_outbound_url("https://example.com:6379/").code, "DISALLOWED_PORT")

        rebind = validate_outbound_url(
            "https://rebind.attacker.test/hook",
            resolver=lambda _host: ["127.0.0.1"],
        )
        self.assertFalse(rebind.allowed)
        self.assertEqual(rebind.code, "DNS_REBINDING_BLOCKED")

    def test_cli_demo_and_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["results"][0]["allowed"])
        self.assertFalse(data["results"][1]["allowed"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_strict = main(["--demo", "--strict"])
        self.assertEqual(rc_strict, 1)


if __name__ == "__main__":
    unittest.main()
