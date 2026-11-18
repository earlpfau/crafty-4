"""Parse trusted proxy networks and resolve client IP addresses."""

import ipaddress
import logging
import typing as t

logger = logging.getLogger(__name__)

UNKNOWN_IP = "0.0.0.0"

IPNetwork = t.Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddress = t.Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


def parse_trusted_proxies(entries: t.Iterable[t.Any]) -> t.List[IPNetwork]:
    """Parse configured trusted proxy addresses and networks.

    Whitespace and blank entries are ignored. Invalid entries, including
    hostnames, are logged and skipped. CIDR entries may contain host bits.

    Args:
        entries: Trusted proxy configuration entries.

    Returns:
        list[IPNetwork]: Parsed IPv4 and IPv6 networks.
    """
    networks = []
    for entry in entries or []:
        text = str(entry).strip()
        if not text:
            continue
        try:
            networks.append(ipaddress.ip_network(text, strict=False))
        except ValueError:
            logger.warning(f"Ignoring invalid trusted proxy entry: {text!r}")
    return networks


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
) -> str:
    """Resolve the client IP from the socket address and proxy headers.

    With no parsed trusted networks, X-Real-IP takes precedence over the
    leftmost X-Forwarded-For entry. With trusted networks, headers are used
    only for a trusted socket address. X-Forwarded-For then takes precedence
    and is scanned from the right for the first untrusted hop; if all hops
    are trusted, the leftmost is used. X-Real-IP is the fallback header.
    Without an applicable header, the socket address is used.

    Args:
        socket_ip: Socket peer address, or None.
        headers: Request headers.
        trusted_proxies: Trusted proxy configuration entries.

    Returns:
        str: The client address, with IPv4-mapped IPv6 converted to IPv4,
        or "0.0.0.0" if the socket or selected header address is invalid.
    """
    socket_address = _parse_ip(socket_ip)
    if socket_address is None:
        return UNKNOWN_IP

    networks = parse_trusted_proxies(trusted_proxies)
    if not networks:
        # No trusted proxies configured: accept headers from every client, for
        # backward compatibility.
        header_ip = _legacy_header_ip(headers)
        if header_ip is None:
            return str(socket_address)
        return _ip_or_unknown(_parse_ip(header_ip))

    if not _is_trusted_proxy(socket_address, networks):
        return str(socket_address)

    forwarded = headers.get("X-Forwarded-For")
    if forwarded:
        return _client_from_forwarded_for(forwarded, networks)
    real_ip = headers.get("X-Real-IP")
    if real_ip:
        return _ip_or_unknown(_parse_ip(real_ip))
    return str(socket_address)
