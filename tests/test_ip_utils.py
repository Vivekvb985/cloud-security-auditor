"""
test_ip_utils.py
----------------
Full test suite for auditor/ip_utils.py.

How to run:
    python -m pytest tests/test_ip_utils.py -v

No network calls happen here — we only pass strings into functions
and check what comes back. Fast, reliable, offline.

Each test class covers one function.  Inside each class, each test
method covers a single scenario (one input → one expected result).

Naming pattern: test_<what_we_test>_<expected_outcome>
"""

import pytest
from auditor.ip_utils import (
    is_loopback,
    is_private,
    is_link_local,
    is_cloud_metadata,
    is_restricted,
)


# ---------------------------------------------------------------------------
# is_loopback()
# ---------------------------------------------------------------------------

class TestIsLoopback:
    """
    Loopback addresses point back to the machine running the code.
    IPv4: anything in 127.0.0.0/8   (127.0.0.1 is the most common)
    IPv6: ::1
    """

    def test_ipv4_loopback_standard(self):
        """127.0.0.1 is the classic 'localhost' address."""
        assert is_loopback("127.0.0.1") is True

    def test_ipv4_loopback_other_in_range(self):
        """127.x.x.x other than .1 are also loopback — the whole /8 is reserved."""
        assert is_loopback("127.0.0.2") is True

    def test_ipv4_loopback_end_of_range(self):
        """127.255.255.255 is the last address in the loopback block."""
        assert is_loopback("127.255.255.255") is True

    def test_ipv6_loopback(self):
        """::1 is the IPv6 equivalent of 127.0.0.1."""
        assert is_loopback("::1") is True

    def test_public_ip_not_loopback(self):
        """A real internet address must NOT be treated as loopback."""
        assert is_loopback("8.8.8.8") is False

    def test_private_ip_not_loopback(self):
        """Private IPs are internal, but they are not loopback."""
        assert is_loopback("192.168.1.1") is False

    def test_invalid_ip_returns_false(self):
        """Garbage input should return False, not crash."""
        assert is_loopback("not-an-ip") is False

    def test_empty_string_returns_false(self):
        """An empty string is not a valid IP — must not raise an exception."""
        assert is_loopback("") is False

    def test_ipv4_mapped_ipv6_loopback(self):
        """::ffff:127.0.0.1 is IPv4 loopback wrapped in IPv6 notation."""
        assert is_loopback("::ffff:127.0.0.1") is True


# ---------------------------------------------------------------------------
# is_private()
# ---------------------------------------------------------------------------

class TestIsPrivate:
    """
    Private IP ranges are reserved for internal networks (RFC 1918).
    They are NOT routable on the public internet.
    Three blocks exist:
        10.0.0.0/8        (large corporate networks)
        172.16.0.0/12     (medium-sized networks)
        192.168.0.0/16    (home routers)
    """

    def test_10_range_start(self):
        """10.0.0.1 — first usable address in the 10.x block."""
        assert is_private("10.0.0.1") is True

    def test_10_range_deep(self):
        """10.100.200.50 — deep inside the 10.x block, still private."""
        assert is_private("10.100.200.50") is True

    def test_172_range_boundary_start(self):
        """172.16.0.1 — first address in the 172.16-31 block."""
        assert is_private("172.16.0.1") is True

    def test_172_range_boundary_end(self):
        """172.31.255.255 — last address in the 172.16-31 block."""
        assert is_private("172.31.255.255") is True

    def test_172_outside_private_range(self):
        """172.15.x.x is just below the private range — should be public."""
        assert is_private("172.15.0.1") is False

    def test_192_168_range(self):
        """192.168.1.1 — typical home router address, definitely private."""
        assert is_private("192.168.1.1") is True

    def test_192_168_range_end(self):
        """192.168.255.255 — last address in the 192.168 block."""
        assert is_private("192.168.255.255") is True

    def test_public_google_dns(self):
        """8.8.8.8 is Google's public DNS — must not be blocked."""
        assert is_private("8.8.8.8") is False

    def test_public_cloudflare_dns(self):
        """1.1.1.1 is Cloudflare's public DNS — must not be blocked."""
        assert is_private("1.1.1.1") is False

    def test_invalid_ip_returns_false(self):
        """Bad input should never raise an exception."""
        assert is_private("999.999.999.999") is False

    def test_ipv4_mapped_ipv6_private(self):
        """::ffff:192.168.0.1 is a private IPv4 address in IPv6 clothing."""
        assert is_private("::ffff:192.168.0.1") is True


# ---------------------------------------------------------------------------
# is_link_local()
# ---------------------------------------------------------------------------

class TestIsLinkLocal:
    """
    Link-local addresses (169.254.0.0/16) are only usable on the local
    network segment — they are never routed across the internet.
    The cloud metadata IP (169.254.169.254) lives in this range.
    """

    def test_link_local_start_of_range(self):
        """169.254.0.1 — first usable link-local address."""
        assert is_link_local("169.254.0.1") is True

    def test_link_local_end_of_range(self):
        """169.254.255.255 — last link-local address."""
        assert is_link_local("169.254.255.255") is True

    def test_cloud_metadata_ip_is_link_local(self):
        """169.254.169.254 is inside the link-local range, so it must match."""
        assert is_link_local("169.254.169.254") is True

    def test_public_ip_not_link_local(self):
        """8.8.8.8 is a public internet address — not link-local."""
        assert is_link_local("8.8.8.8") is False

    def test_private_ip_not_link_local(self):
        """192.168.1.1 is private but NOT link-local."""
        assert is_link_local("192.168.1.1") is False

    def test_169_outside_link_local(self):
        """169.253.x.x is just below the link-local range — not link-local."""
        assert is_link_local("169.253.255.255") is False

    def test_invalid_ip_returns_false(self):
        """Garbage input must return False without crashing."""
        assert is_link_local("hello world") is False

    def test_ipv6_link_local(self):
        """fe80::1 is the IPv6 link-local prefix — also blocked."""
        assert is_link_local("fe80::1") is True


# ---------------------------------------------------------------------------
# is_cloud_metadata()
# ---------------------------------------------------------------------------

class TestIsCloudMetadata:
    """
    Only ONE specific IP is the cloud metadata endpoint: 169.254.169.254.
    Other link-local addresses should NOT trigger this specific check.
    """

    def test_exact_cloud_metadata_ip(self):
        """The exact AWS/GCP/Azure metadata IP must return True."""
        assert is_cloud_metadata("169.254.169.254") is True

    def test_other_link_local_not_metadata(self):
        """A different link-local IP is NOT the metadata endpoint."""
        assert is_cloud_metadata("169.254.0.1") is False

    def test_public_ip_not_metadata(self):
        """A public IP is definitely not the cloud metadata endpoint."""
        assert is_cloud_metadata("8.8.8.8") is False

    def test_private_ip_not_metadata(self):
        """A private IP is not the metadata endpoint."""
        assert is_cloud_metadata("192.168.1.1") is False

    def test_loopback_not_metadata(self):
        """127.0.0.1 is loopback, not the cloud metadata endpoint."""
        assert is_cloud_metadata("127.0.0.1") is False

    def test_invalid_ip_returns_false(self):
        """Invalid input must not crash the function."""
        assert is_cloud_metadata("169.254.169.254.extra") is False


# ---------------------------------------------------------------------------
# is_restricted()
# ---------------------------------------------------------------------------

class TestIsRestricted:
    """
    is_restricted() is the master gatekeeper.
    It blocks loopback, private, link-local, shared IPv4, and multicast addresses.
    ssrf_guard.py calls this one function — it never calls the others directly.
    """

    def test_loopback_is_restricted(self):
        """127.0.0.1 is loopback → must be blocked."""
        assert is_restricted("127.0.0.1") is True

    def test_ipv6_loopback_is_restricted(self):
        """::1 is the IPv6 loopback → must be blocked."""
        assert is_restricted("::1") is True

    def test_10_private_is_restricted(self):
        """10.x.x.x is private → must be blocked."""
        assert is_restricted("10.0.0.1") is True

    def test_172_private_is_restricted(self):
        """172.16.x.x is private → must be blocked."""
        assert is_restricted("172.16.0.1") is True

    def test_192_168_private_is_restricted(self):
        """192.168.x.x is private → must be blocked."""
        assert is_restricted("192.168.1.1") is True

    def test_cloud_metadata_is_restricted(self):
        """169.254.169.254 is link-local (cloud metadata) → must be blocked."""
        assert is_restricted("169.254.169.254") is True

    def test_link_local_is_restricted(self):
        """Any link-local IP, not just the metadata one, must be blocked."""
        assert is_restricted("169.254.0.1") is True

    @pytest.mark.parametrize("ip", ["100.64.0.0", "100.127.255.255"])
    def test_shared_ipv4_boundaries_are_restricted(self, ip):
        assert is_restricted(ip) is True

    @pytest.mark.parametrize("ip", ["100.63.255.255", "100.128.0.0"])
    def test_addresses_next_to_shared_ipv4_range_are_not_restricted(self, ip):
        assert is_restricted(ip) is False

    @pytest.mark.parametrize("ip", ["224.0.0.1", "ff02::1"])
    def test_multicast_is_restricted(self, ip):
        assert is_restricted(ip) is True

    @pytest.mark.parametrize("ip", ["::ffff:100.64.0.1", "::ffff:224.0.0.1"])
    def test_ipv4_mapped_shared_and_multicast_addresses_are_restricted(self, ip):
        assert is_restricted(ip) is True

    def test_public_google_dns_not_restricted(self):
        """8.8.8.8 is a public IP → must NOT be blocked."""
        assert is_restricted("8.8.8.8") is False

    def test_public_cloudflare_dns_not_restricted(self):
        """1.1.1.1 is a public IP → must NOT be blocked."""
        assert is_restricted("1.1.1.1") is False

    def test_real_website_ip_not_restricted(self):
        """93.184.216.34 is example.com's IP → must NOT be blocked."""
        assert is_restricted("93.184.216.34") is False

    def test_invalid_ip_not_restricted(self):
        """
        An invalid IP string is not an IP at all, so we return False.
        The calling code (ssrf_guard.py) will catch invalid hostnames
        separately when it tries to resolve them with socket.getaddrinfo().
        """
        assert is_restricted("not-an-ip") is False

    def test_ipv4_mapped_ipv6_private_is_restricted(self):
        """::ffff:10.0.0.1 is a private IPv4 address in IPv6 form → blocked."""
        assert is_restricted("::ffff:10.0.0.1") is True

    def test_ipv4_mapped_ipv6_loopback_is_restricted(self):
        """::ffff:127.0.0.1 is loopback in IPv6 form → blocked."""
        assert is_restricted("::ffff:127.0.0.1") is True
