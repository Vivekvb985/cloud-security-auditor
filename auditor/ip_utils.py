"""
ip_utils.py
-----------
Pure helper functions for classifying IP addresses.

This module has NO side-effects (no network calls, no I/O).
All it does is look at an IP address string and answer yes/no questions
about what kind of address it is.

We use Python's built-in `ipaddress` module — no pip install needed.

Why do we need this?
    When a user gives us a URL like "http://my-server.com", we convert
    the domain name to an IP address and then ask:
      "Is this IP dangerous to connect to?"
    This module answers that question.

Dangerous IPs we block:
    - Loopback  : 127.x.x.x or ::1  → your own machine
    - Private   : 10.x, 172.16-31.x, 192.168.x  → internal networks
    - Link-local: 169.254.x.x  → special local range, not routable on the internet
    - Cloud metadata: 169.254.169.254  → lets attackers steal cloud credentials
    - Shared IPv4 space: 100.64.0.0/10
    - Multicast: IPv4 and IPv6 addresses for groups of receivers
"""

import ipaddress

# The exact IP address used by AWS, GCP, and Azure to serve
# instance metadata (secrets, credentials, config).
# Blocking this one IP is critical for cloud security.
CLOUD_METADATA_IP = "169.254.169.254"
SHARED_IPV4_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")


def _parse(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """
    Safely convert an IP string into a Python ipaddress object.

    Why a helper?
        ipaddress.ip_address() raises a ValueError for bad input like
        "not-an-ip" or "999.999.999.999".  Instead of letting every
        function crash, we catch that here and return None.

    What is IPv4-mapped IPv6?
        Some systems represent the IPv4 address 1.2.3.4 as the IPv6
        address ::ffff:1.2.3.4.  We unwrap that so our IPv4 checks
        still work correctly.

    Args:
        ip: A string like "192.168.1.1" or "::1".

    Returns:
        An ipaddress object, or None if the string is not a valid IP.
    """
    try:
        addr = ipaddress.ip_address(ip)
        # If this is an IPv4-mapped IPv6 address (e.g. ::ffff:127.0.0.1),
        # unwrap it to its plain IPv4 form so all our IPv4 checks work.
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return addr.ipv4_mapped
        return addr
    except ValueError:
        # The string was not a valid IP address at all.
        return None


def is_loopback(ip: str) -> bool:
    """
    Return True if the IP is a loopback address.

    What is loopback?
        Loopback addresses point back to your own machine.
        - IPv4 loopback: anything in 127.0.0.0/8 (e.g. 127.0.0.1)
        - IPv6 loopback: ::1

    Why block it?
        An attacker could trick our server into fetching
        http://127.0.0.1/admin — which is our OWN admin panel.

    Args:
        ip: An IP address string.

    Returns:
        True if loopback, False otherwise (also False for invalid IPs).

    Examples:
        >>> is_loopback("127.0.0.1")   # True
        >>> is_loopback("::1")         # True
        >>> is_loopback("8.8.8.8")     # False
        >>> is_loopback("not-an-ip")   # False
    """
    addr = _parse(ip)
    if addr is None:
        return False
    return addr.is_loopback


def is_private(ip: str) -> bool:
    """
    Return True if the IP is in a private (internal network) range.

    What are private ranges?
        These are IP blocks reserved for internal use — home routers,
        office networks, data-center internal traffic.
        They are defined by RFC 1918:
          - 10.0.0.0   – 10.255.255.255   (10.0.0.0/8)
          - 172.16.0.0 – 172.31.255.255   (172.16.0.0/12)
          - 192.168.0.0– 192.168.255.255  (192.168.0.0/16)

    Why block it?
        Fetching http://192.168.1.1 might hit someone's home router
        config page or an internal company service.

    Note on link-local (169.254.x.x):
        Python's .is_private does NOT include link-local addresses in
        older Python versions, so we handle those separately in
        is_link_local().

    Args:
        ip: An IP address string.

    Returns:
        True if private, False otherwise (also False for invalid IPs).

    Examples:
        >>> is_private("10.0.0.1")      # True
        >>> is_private("172.16.0.1")    # True
        >>> is_private("192.168.1.1")   # True
        >>> is_private("8.8.8.8")       # False
    """
    addr = _parse(ip)
    if addr is None:
        return False
    return addr.is_private


def is_link_local(ip: str) -> bool:
    """
    Return True if the IP is a link-local address (169.254.0.0/16).

    What is link-local?
        The 169.254.0.0/16 range is used for auto-configuration when a
        device can't get an IP from a DHCP server.  These addresses are
        never routed across the internet — they only work on the local link.

    Why block it?
        The cloud metadata endpoint 169.254.169.254 lives inside this
        range.  Blocking the entire /16 is the safest approach.

    Args:
        ip: An IP address string.

    Returns:
        True if link-local, False otherwise (also False for invalid IPs).

    Examples:
        >>> is_link_local("169.254.0.1")      # True
        >>> is_link_local("169.254.169.254")  # True  (cloud metadata)
        >>> is_link_local("8.8.8.8")          # False
    """
    addr = _parse(ip)
    if addr is None:
        return False
    return addr.is_link_local


def is_cloud_metadata(ip: str) -> bool:
    """
    Return True if the IP is exactly 169.254.169.254.

    What is the cloud metadata endpoint?
        All major cloud providers (AWS, GCP, Azure) run a special HTTP
        service at 169.254.169.254.  When a program inside a cloud VM
        queries this IP, it can retrieve:
          - Temporary security credentials (AWS IAM role tokens)
          - SSH keys, startup scripts, environment variables
          - Network configuration and identity documents

    Why is this especially dangerous?
        An SSRF attack that reaches this endpoint can steal cloud
        credentials and give an attacker full control of the cloud account.
        This is why we call it out explicitly — even though it's already
        inside the link-local range — so the error message can be specific.

    Args:
        ip: An IP address string.

    Returns:
        True only for "169.254.169.254", False for everything else.

    Examples:
        >>> is_cloud_metadata("169.254.169.254")  # True
        >>> is_cloud_metadata("169.254.0.1")      # False
        >>> is_cloud_metadata("8.8.8.8")          # False
    """
    addr = _parse(ip)
    if addr is None:
        return False
    # Compare against the known metadata IP as an ipaddress object
    # so "169.254.169.254" and any equivalent form match correctly.
    return addr == ipaddress.ip_address(CLOUD_METADATA_IP)


def is_restricted(ip: str) -> bool:
    """
    Return True if the IP is dangerous and should be blocked.

    This is the main function that ssrf_guard.py calls.
    It blocks loopback, private, link-local, shared IPv4, and multicast addresses.

    We don't need to check is_cloud_metadata() separately here because
    169.254.169.254 is already covered by is_link_local().

    Args:
        ip: An IP address string.

    Returns:
        True if the IP matches a blocked category, False otherwise.
        Invalid IPs return False (they will be caught later by socket errors).

    Examples:
        >>> is_restricted("127.0.0.1")       # True  — loopback
        >>> is_restricted("10.0.0.1")        # True  — private
        >>> is_restricted("169.254.169.254") # True  — link-local / cloud metadata
        >>> is_restricted("8.8.8.8")         # False — public Google DNS
        >>> is_restricted("not-an-ip")       # False — invalid (not an IP at all)
    """
    addr = _parse(ip)
    if addr is None:
        return False

    return (
        addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or (isinstance(addr, ipaddress.IPv4Address) and addr in SHARED_IPV4_NETWORK)
    )
