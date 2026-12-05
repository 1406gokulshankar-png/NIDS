# test_response.py
# Run with:  python test_response.py
# These tests never touch your firewall: the command runner is replaced by a fake.

import ipaddress
import types

import response


def test_good_address_is_accepted():
    address, problem = response.check_address("203.0.113.45")
    assert problem is None and str(address) == "203.0.113.45"


def test_garbage_is_rejected():
    for bad in ["", "abc", "999.1.1.1", "1.2.3.4; rm -rf /", "1.2.3.4 && echo hi",
                "203.0.113.45/24", "203.0.113", None]:
        address, problem = response.check_address(bad)
        assert address is None and problem, "should have rejected: " + repr(bad)


def test_never_block_list():
    for protected in ["127.0.0.1", "127.255.255.254", "10.1.2.3", "172.16.5.5", "192.168.0.1",
                      "169.254.1.1", "100.64.0.1", "224.0.0.1", "0.0.0.0", "255.255.255.255",
                      "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1"]:
        address, problem = response.check_address(protected)
        assert address is None and problem, "should have refused: " + protected


def test_commands_are_lists_of_plain_words():
    address = ipaddress.ip_address("203.0.113.45")
    cases = {
        ("Windows", "block"): ["netsh", "advfirewall", "firewall", "add", "rule",
                               "name=NIDS_BLOCK_203.0.113.45", "dir=in", "action=block",
                               "remoteip=203.0.113.45"],
        ("Windows", "unblock"): ["netsh", "advfirewall", "firewall", "delete", "rule",
                                 "name=NIDS_BLOCK_203.0.113.45"],
        ("Linux", "block"): ["iptables", "-I", "INPUT", "-s", "203.0.113.45", "-j", "DROP"],
        ("Linux", "unblock"): ["iptables", "-D", "INPUT", "-s", "203.0.113.45", "-j", "DROP"],
    }
    for (system, action), expected in cases.items():
        command = response.build_command(address, action, system=system)
        assert command == expected
        assert all(isinstance(word, str) and " " not in word and ";" not in word for word in command)
    ipv6 = response.build_command(ipaddress.ip_address("2001:db8::1"), "block", system="Linux")
    assert ipv6[0] == "ip6tables"


def test_simulated_mode_runs_nothing():
    original_run, original_enforce = response.subprocess.run, response.ENFORCE

    def must_not_run(*args, **kwargs):
        raise AssertionError("simulated mode must not run any command")

    response.subprocess.run = must_not_run
    response.ENFORCE = False
    try:
        result = response.block_ip("203.0.113.5")
        undone = response.unblock_ip("203.0.113.5")
    finally:
        response.subprocess.run, response.ENFORCE = original_run, original_enforce
    assert result["ok"] and result["mode"] == "simulated"
    assert "203.0.113.5" in result["command"] and "SIMULATED" in result["message"]
    assert undone["ok"] and undone["mode"] == "simulated"


def test_enforce_mode_runs_a_list_without_a_shell():
    original_run, original_enforce = response.subprocess.run, response.ENFORCE
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return types.SimpleNamespace(returncode=0, stdout="Ok.", stderr="")

    response.subprocess.run = fake_run
    response.ENFORCE = True
    try:
        result = response.block_ip("203.0.113.5")
    finally:
        response.subprocess.run, response.ENFORCE = original_run, original_enforce
    assert result["ok"] and result["mode"] == "enforced"
    assert len(calls) == 1
    command, kwargs = calls[0]
    assert isinstance(command, list)                 # a list, not one long string
    assert kwargs.get("shell") is False              # never through a shell


def test_enforce_mode_reports_failures():
    original_run, original_enforce = response.subprocess.run, response.ENFORCE
    response.subprocess.run = lambda command, **kwargs: types.SimpleNamespace(
        returncode=1, stdout="", stderr="The requested operation requires elevation.")
    response.ENFORCE = True
    try:
        result = response.block_ip("203.0.113.5")
    finally:
        response.subprocess.run, response.ENFORCE = original_run, original_enforce
    assert result["ok"] is False and "FAILED" in result["message"] and "elevation" in result["message"]


def test_enforce_mode_refuses_real_addresses():
    original_run, original_enforce = response.subprocess.run, response.ENFORCE

    def must_not_run(*args, **kwargs):
        raise AssertionError("a real address must not reach the firewall")

    original_found = response._protected_cache
    response.subprocess.run = must_not_run
    response.ENFORCE = True
    response._protected_cache = ({}, True)           # 8.8.8.8 may be this computer's DNS server
    try:
        result = response.block_ip("8.8.8.8")        # a real public address
    finally:
        response.subprocess.run, response.ENFORCE = original_run, original_enforce
        response._protected_cache = original_found
    assert result["ok"] is False and "ALLOW_REAL_ADDRESSES" in result["message"]


def test_never_block_wins_in_every_mode():
    for mode in (False, True):
        original_enforce = response.ENFORCE
        response.ENFORCE = mode
        try:
            result = response.block_ip("127.0.0.1")
        finally:
            response.ENFORCE = original_enforce
        assert result["ok"] is False and "never-block" in result["message"]


def test_fake_addresses_are_in_the_test_range_and_repeatable():
    test_net = ipaddress.ip_network("203.0.113.0/24")
    for row in range(2000):
        ip = response.fake_source_ip(row)
        assert ipaddress.ip_address(ip) in test_net
        assert ip.split(".")[-1] not in ("0", "255")
        assert ip == response.fake_source_ip(row)
        assert response.check_address(ip)[1] is None


if __name__ == "__main__":
    test_good_address_is_accepted()
    test_garbage_is_rejected()
    test_never_block_list()
    test_commands_are_lists_of_plain_words()
    test_simulated_mode_runs_nothing()
    test_enforce_mode_runs_a_list_without_a_shell()
    test_enforce_mode_reports_failures()
    test_enforce_mode_refuses_real_addresses()
    test_never_block_wins_in_every_mode()
    test_fake_addresses_are_in_the_test_range_and_repeatable()
    print("test_response: all checks passed")