"""Parse trusted proxy networks and resolve client IP addresses."""

import ipaddress
import logging
import typing as t

logger = logging.getLogger(__name__)

UNKNOWN_IP = "0.0.0.0"
TRUST_ALL_PROXIES = "*"
FORWARDED_FOR = "X-Forwarded-For"
REAL_IP = "X-Real-IP"
CLIENT_IP_HEADERS = (FORWARDED_FOR, REAL_IP)

IPNetwork = t.Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddress = t.Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


def parse_trusted_proxies(entries: t.Iterable[t.Any]) -> t.List[IPNetwork]:
    """Convert proxy addresses and ranges to IP networks.

    Entries are stripped of whitespace. Blank entries and "*" are skipped.
    IP addresses and CIDR ranges are accepted, including ranges with host
    bits set. Invalid entries, including hostnames, are logged and skipped.

    Args:
        entries: Trusted proxy configuration entries.

    Returns:
        list[IPNetwork]: Parsed IPv4 and IPv6 networks.
    """
    networks = []
    for entry in entries or []:
        text = str(entry).strip()
        if not text or text == TRUST_ALL_PROXIES:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            logger.warning(f"Ignoring invalid trusted proxy entry: {text!r}")
    return networks


def trusts_all_proxies(entries: t.Iterable[t.Any]) -> bool:
    """Check whether the entries include the wildcard.

    Args:
        entries: Trusted proxy configuration entries.

    Returns:
        bool: True if an entry equals "*" after whitespace is stripped.
    """
    return any(str(entry).strip() == TRUST_ALL_PROXIES for entry in entries or [])


def normalize_client_ip_header(value: t.Any) -> str:
    """Return the canonical name of a supported client IP header.

    Args:
        value: Configured header name, matched without regard to case or
            surrounding whitespace.

    Returns:
        str: X-Forwarded-For or X-Real-IP. Unrecognized values, including
        None and blank values, return X-Forwarded-For.
    """
    text = str(value or "").strip().lower()
    for name in CLIENT_IP_HEADERS:
        if text == name.lower():
            return name
    return FORWARDED_FOR


def _parse_ip(value: t.Optional[str]) -> t.Optional[IPAddress]:
    if not value:
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    # Treat IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) as plain IPv4
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def _ip_or_unknown(address: t.Optional[IPAddress]) -> str:
    return str(address) if address is not None else UNKNOWN_IP


def _is_trusted_proxy(address: IPAddress, networks: t.List[IPNetwork]) -> bool:
    return any(address in network for network in networks)


def _legacy_header_ip(headers: t.Mapping[str, str]) -> t.Optional[str]:
    raw = headers.get("X-Real-IP") or headers.get("X-Forwarded-For")
    return raw.split(",")[0] if raw else None


def _client_from_forwarded_for(forwarded: str, networks: t.List[IPNetwork]) -> str:
    # Proxies append to X-Forwarded-For, so the client controls the leftmost
    # entries. Walk from the right, past our own proxies, and stop at the first
    # address a trusted proxy reported.
    hops = forwarded.split(",")
    for hop in reversed(hops):
        address = _parse_ip(hop)
        if address is None or not _is_trusted_proxy(address, networks):
            return _ip_or_unknown(address)
    # Every hop is one of our proxies, so the leftmost one made the request
    return _ip_or_unknown(_parse_ip(hops[0]))


def resolve_client_ip(
    socket_ip: t.Optional[str],
    headers: t.Mapping[str, str],
    trusted_proxies: t.Iterable[t.Any],
    client_ip_header: t.Any = FORWARDED_FOR,
) -> str:
    """Determine the client IP address from the socket and proxy headers.

    For a listed proxy, read only the configured header. Choose a header the
    proxy sets or overwrites; a forwarded client-supplied header can be
    spoofed. X-Forwarded-For is read right to left, stopping at the first
    address outside the trusted networks, or using the leftmost address when
    all are trusted. The proxy must append to or overwrite this header.
    X-Real-IP contains a single address. A missing header uses the socket
    address.

    With "*" in trusted_proxies, the setting has no effect. Headers are
    accepted from every client, using X-Real-IP first, then the leftmost
    X-Forwarded-For entry. Any client can spoof its IP in this mode. With
    no valid networks or an unlisted socket address, headers are ignored.

    Args:
        socket_ip: Socket peer address, or None.
        headers: Request headers.
        trusted_proxies: Trusted proxy configuration entries.
        client_ip_header: Header to read from a listed proxy. Defaults to
            X-Forwarded-For; X-Real-IP is also supported.

    Returns:
        str: The client address, with IPv4-mapped IPv6 converted to IPv4,
        or "0.0.0.0" if the socket or selected header address is invalid.
    """
    socket_address = _parse_ip(socket_ip)
    if socket_address is None:
        return UNKNOWN_IP

    if trusts_all_proxies(trusted_proxies):
        # "*" accepts headers from every client, as Crafty always did before
        header_ip = _legacy_header_ip(headers)
        if header_ip is None:
            return str(socket_address)
        return _ip_or_unknown(_parse_ip(header_ip))

    networks = parse_trusted_proxies(trusted_proxies)
    if not networks or not _is_trusted_proxy(socket_address, networks):
        return str(socket_address)

    # Read only the header the proxy is configured to set. A proxy passes the
    # other header through from the client untouched.
    if normalize_client_ip_header(client_ip_header) == REAL_IP:
        real_ip = headers.get(REAL_IP)
        if real_ip:
            return _ip_or_unknown(_parse_ip(real_ip))
        return str(socket_address)
    forwarded = headers.get(FORWARDED_FOR)
    if forwarded:
        return _client_from_forwarded_for(forwarded, networks)
    return str(socket_address)
