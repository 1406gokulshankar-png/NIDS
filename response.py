# response.py
# Purpose: ANALYST-APPROVED response: blocking (and unblocking) a source address.
#
# IMPORTANT, in plain words:
#   * NSL-KDD has NO real IP addresses. The addresses used in this project are FAKE and come
#     from 203.0.113.0/24, a range reserved for documentation, so blocking one can never
#     hurt a real device.
#   * By default (ENFORCE = False) nothing is run. The firewall command is only generated
#     and recorded ("simulated mode").
#   * Commands are built as LISTS and never run through a shell, so a strange input can
#     not sneak extra commands in.

import ipaddress
import platform
import subprocess

COMMAND_TIMEOUT = 15           # seconds before a firewall command is given up on
# ---------------------------------------------------------

SYSTEM = platform.system()     # looked up once, at load time ("Windows", "Linux", ...)

# ---------------- Settings you can change ----------------
ENFORCE = False                # False = only RECORD the command. True = really run it (needs admin/root rights).
ALLOW_REAL_ADDRESSES = False   # Even if ENFORCE is True, only touch the documentation test ranges below.
RULE_PREFIX = "NIDS_BLOCK"     # name given to Windows firewall rules
COMMAND_TIMEOUT = 15           # seconds before a firewall command is given up on
# ---------------------------------------------------------

# Addresses that must NEVER be blocked (this computer, your own network, special ranges)
NEVER_BLOCK = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8",                                      # loopback: this computer
    "0.0.0.0/8",                                        # "this network"
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",    # private networks (your LAN, router, ...)
    "169.254.0.0/16",                                   # link-local
    "100.64.0.0/10",                                    # shared (carrier-grade NAT) space
    "224.0.0.0/4",                                      # multicast
    "240.0.0.0/4",                                      # reserved, includes the broadcast address
    "::1/128", "::/128", "fe80::/10", "fc00::/7", "ff00::/8",   # IPv6: loopback, unspecified, link-local, private, multicast
)]

# Documentation ranges: reserved for examples, never used on the real internet
TEST_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def fake_source_ip(row_index):
    """A FAKE address for an alert (the dataset has none). The same test row always gets
    the same address, so demos can be repeated."""
    host = 1 + (int(row_index) * 31) % 254          # 1 ... 254
    return f"203.0.113.{host}"


def check_address(ip_text):
    """Validate an address. Returns (address, None) if it may be blocked, or (None, reason)."""
    text = str(ip_text or "").strip()
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None, f"'{text}' is not a valid IP address."

    # "::ffff:127.0.0.1" is IPv4 loopback in disguise: judge the IPv4 address inside it
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped

    for network in NEVER_BLOCK:
        if address in network:
            return None, f"{address} is on the never-block list ({network}), so it can not be blocked."
    if (address.is_loopback or address.is_multicast or address.is_unspecified
            or address.is_link_local or address.is_reserved):
        return None, f"{address} is a special-purpose address, so it can not be blocked."
    return address, None


def build_command(address, action, system=None):
    """The firewall command as a LIST of words (never one long string, never run by a shell).
    action is "block" or "unblock"."""
    system = system or SYSTEM
    ip = str(address)

    if system == "Windows":
        rule = f"{RULE_PREFIX}_{ip.replace(':', '_')}"          # no spaces in the rule name
        if action == "block":
            return ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule}",
                    "dir=in", "action=block", f"remoteip={ip}"]
        return ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"]

    tool = "ip6tables" if address.version == 6 else "iptables"
    if action == "block":
        return [tool, "-I", "INPUT", "-s", ip, "-j", "DROP"]
    return [tool, "-D", "INPUT", "-s", ip, "-j", "DROP"]


def run_command(command):
    """Run a command WITHOUT a shell. Returns (worked, text)."""
    try:
        done = subprocess.run(command, capture_output=True, text=True,
                              timeout=COMMAND_TIMEOUT, shell=False)
    except FileNotFoundError:
        return False, f"{command[0]} was not found on this computer."
    except subprocess.TimeoutExpired:
        return False, "the command timed out."
    except OSError as error:
        return False, str(error)
    output = ((done.stdout or "") + (done.stderr or "")).strip()[:200]
    return done.returncode == 0, output or f"exit code {done.returncode}"


def _act(ip_text, action):
    """Shared by block_ip and unblock_ip. Always returns a dictionary:
    {"ok": True/False, "mode": "simulated"/"enforced"/None, "command": text or None, "message": text}"""
    address, problem = check_address(ip_text)
    if problem:
        return {"ok": False, "mode": None, "command": None, "message": problem}

    command = build_command(address, action)
    command_text = " ".join(command)

    if not ENFORCE:                                   # simulated mode: record only
        return {"ok": True, "mode": "simulated", "command": command_text,
                "message": f"SIMULATED, nothing was run. Recorded command: {command_text}"}

    if not ALLOW_REAL_ADDRESSES and not any(address in net for net in TEST_NETS):
        return {"ok": False, "mode": None, "command": command_text,
                "message": f"{address} is not in a documentation test range and "
                           "ALLOW_REAL_ADDRESSES is False, so the firewall was not touched."}

    worked, output = run_command(command)
    return {"ok": worked, "mode": "enforced", "command": command_text,
            "message": ("Command run: " if worked else "Command FAILED: ") + output}


def block_ip(ip_text):
    """Block an address (simulated unless ENFORCE is True)."""
    return _act(ip_text, "block")


def unblock_ip(ip_text):
    """Remove the block again (simulated unless ENFORCE is True)."""
    return _act(ip_text, "unblock")