import pytest
from tornado.httputil import HTTPHeaders

from app.classes.web.client_ip import parse_trusted_proxies, resolve_client_ip

PROXY = "172.17.0.1"
CLIENT = "198.51.100.20"
SPOOFED = "203.0.113.7"


def headers(**values):
    result = HTTPHeaders()
    for name, value in values.items():
        result[name.replace("_", "-")] = value
    return result


def test_untrusted_socket_ignores_forwarding_headers():
    resolved = resolve_client_ip(
        CLIENT,
        headers(X_Forwarded_For=SPOOFED, X_Real_IP=SPOOFED),
        [PROXY],
    )
    assert resolved == CLIENT


def test_trusted_proxy_reports_the_client_it_saw():
    resolved = resolve_client_ip(PROXY, headers(X_Forwarded_For=CLIENT), [PROXY])
    assert resolved == CLIENT


def test_spoofed_leftmost_forwarded_entry_is_ignored_behind_trusted_proxy():
    # nginx appends the real client to whatever X-Forwarded-For it received
    resolved = resolve_client_ip(
        PROXY, headers(X_Forwarded_For=f"{SPOOFED}, {CLIENT}"), [PROXY]
    )
    assert resolved == CLIENT


def test_chain_of_trusted_proxies_is_skipped():
    resolved = resolve_client_ip(
        PROXY,
        headers(X_Forwarded_For=f"{SPOOFED}, {CLIENT}, 10.0.0.5"),
        [PROXY, "10.0.0.0/8"],
    )
    assert resolved == CLIENT


def test_real_ip_header_used_only_from_trusted_proxy():
    assert resolve_client_ip(PROXY, headers(X_Real_IP=CLIENT), [PROXY]) == CLIENT
    assert resolve_client_ip(CLIENT, headers(X_Real_IP=SPOOFED), [PROXY]) == CLIENT


def test_trusted_proxy_without_headers_returns_socket_address():
    assert resolve_client_ip(PROXY, headers(), [PROXY]) == PROXY


def test_invalid_forwarded_entry_is_reported_as_unknown():
    resolved = resolve_client_ip(PROXY, headers(X_Forwarded_For="not-an-ip"), [PROXY])
    assert resolved == "0.0.0.0"


def test_empty_trusted_list_keeps_accepting_headers_from_any_client():
    resolved = resolve_client_ip(
        CLIENT, headers(X_Forwarded_For=f"{SPOOFED}, {PROXY}"), []
    )
    assert resolved == SPOOFED


def test_blank_trusted_entry_is_treated_as_empty_list():
    # The config page saves an empty field as [""]
    resolved = resolve_client_ip(CLIENT, headers(X_Forwarded_For=SPOOFED), [""])
    assert resolved == SPOOFED


def test_ipv4_mapped_socket_address_matches_ipv4_proxy():
    resolved = resolve_client_ip(
        f"::ffff:{PROXY}", headers(X_Forwarded_For=CLIENT), [PROXY]
    )
    assert resolved == CLIENT


@pytest.mark.parametrize(
    "entries, expected",
    [
        ([" 10.0.0.1", "10.0.0.2 "], ["10.0.0.1/32", "10.0.0.2/32"]),
        (["", "  "], []),
        (["172.16.0.0/12"], ["172.16.0.0/12"]),
        (["10.0.0.1/8"], ["10.0.0.0/8"]),
        (["proxy.local", "10.0.0.1"], ["10.0.0.1/32"]),
    ],
)
def test_trusted_proxy_entries_are_cleaned(entries, expected):
    assert [str(net) for net in parse_trusted_proxies(entries)] == expected
