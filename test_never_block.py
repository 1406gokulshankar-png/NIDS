# test_never_block.py
# Gateway, DNS servers, own addresses and private ranges.   Run: pytest test_never_block.py

import ipaddress

import response


def test_gateway_dns_and_own_addresses_are_refused(monkeypatch):
    found = {ipaddress.ip_address(ip): why for ip, why in
             [("203.0.113.1", "default gateway"), ("203.0.113.2", "DNS server"),
              ("192.168.56.10", "this computer")]}
    monkeypatch.setattr(response, "_protected_cache", (found, True))
    monkeypatch.setattr(response, "ALLOW_PRIVATE_NETWORKS", ["192.168.56.0/24"])
    for ip in ("203.0.113.1", "203.0.113.2", "192.168.56.10", "127.0.0.1", "10.0.0.1"):
        address, problem = response.check_address(ip)
        assert address is None and "never-block" in problem, ip
    assert response.check_address("192.168.56.20")[1] is None          # explicitly allowed


def test_private_is_refused_by_default():
    assert response.ENFORCE is False and response.ALLOW_PRIVATE_NETWORKS == []
    assert response.check_address("192.168.56.20")[0] is None
