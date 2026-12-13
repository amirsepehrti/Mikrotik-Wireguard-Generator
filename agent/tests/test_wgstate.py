import json

import pytest

from conftest import base_spec
from mtagent.__main__ import human_age, human_bytes
from mtagent.planner import apply
from mtagent.wgstate import firewall_status, parse_duration, read_wireguard

PRIV = "SERVERPRIVKEY0000000000000000000000000000000="


@pytest.mark.parametrize("raw,sec", [
    ("2m14s", 134), ("45s", 45), ("1w2d3h4m5s", 788645), ("1d03:04:05", 97445), ("00:01:23", 83),
    ("83", 83), ("1.5", 1), ("500ms", 0), ("", None), (None, None), ("never", None), ("garbage", None),
])
def test_parse_duration(raw, sec):
    assert parse_duration(raw) == sec


def test_firewall_status_detects_blocking_drop():
    rules = [{"chain": "input", "action": "accept", "connection-state": "established,related"},
             {"chain": "input", "action": "drop", "connection-state": "invalid"},
             {"chain": "input", "action": "drop", "in-interface-list": "!LAN", "comment": "drop not LAN"},
             {"chain": "input", "action": "accept", "protocol": "udp", "dst-port": "500,13000-14000"}]
    assert firewall_status(rules, 13231) == {"accept": True, "blocked_by": "drop not LAN"}
    rules.insert(0, rules.pop())
    assert firewall_status(rules, 13231) == {"accept": True, "blocked_by": None}
    assert firewall_status(rules, 51820) == {"accept": False, "blocked_by": "drop not LAN"}
    rules[0]["disabled"] = "true"
    assert firewall_status(rules, 13231)["accept"] is False


def test_empty_router(transport):
    transport.connect()
    s = read_wireguard(transport)
    assert s["interfaces"] == [] and s["orphan_peers"] == [] and s["totals"]["peers"] == 0


def test_reads_applied_config_without_secrets(router, transport):
    transport.connect()
    assert apply(transport, base_spec(peers=3, priv=PRIV), backup=False)["ok"]
    # simulate live data as RouterOS reports it
    peers = router.lists["interface/wireguard/peers"]
    peers[0].update({"last-handshake": "1m5s", "rx": "123456", "tx": "7890",
                     "current-endpoint-address": "198.51.100.7", "current-endpoint-port": "40112"})
    peers[1].update({"last-handshake": "3h2m"})
    peers[2].update({"disabled": "true"})
    router.single["ip/cloud"] = {"ddns-enabled": "true", "dns-name": "abc123.sn.mynetname.net",
                                 "public-address": "203.0.113.9"}

    s = read_wireguard(transport)
    blob = json.dumps(s)
    assert PRIV not in blob and "PSK0" not in blob and "private-key" not in blob and "preshared-key" not in blob

    (i,) = s["interfaces"]
    assert i["name"] == "wg0" and i["listen-port"] == "13231" and i["addresses"] == ["10.10.10.1/24"]
    assert i["public-key"]  # derived by the fake router from the private key
    # the agent placed the accept rule above defconf "drop all not coming from LAN"
    assert i["firewall"] == {"accept": True, "blocked_by": None}
    assert [p["status"] for p in i["peers"]] == ["online", "idle", "disabled"]
    p0 = i["peers"][0]
    assert p0["handshake_seconds"] == 65 and p0["rx"] == 123456 and p0["tx"] == 7890 and p0["has_psk"] is True
    assert p0["comment"] == "wire-1" and p0["current-endpoint-address"] == "198.51.100.7"
    assert i["counts"] == {"online": 1, "idle": 1, "never": 0, "disabled": 1}
    assert i["suggest"] == {"cidr": "10.10.10.0/24", "server_ip": "10.10.10.1", "used": 3,
                            "next_free": "10.10.10.5", "free_after": 250}
    assert s["endpoint"] == {"dns_name": "abc123.sn.mynetname.net", "public_address": "203.0.113.9"}
    assert s["totals"] == {"interfaces": 1, "peers": 3, "online": 1}


def test_masked_psk_and_orphan_peer(router, transport):
    transport.connect()
    router._append("interface/wireguard/peers", {"interface": "wg9", "public-key": "X=", "preshared-key": "*****",
                                                 "allowed-address": "10.9.0.2/32"})
    s = read_wireguard(transport)
    (o,) = s["orphan_peers"]
    assert o["has_psk"] is None and o["status"] == "never" and "preshared-key" not in o


def test_cli_helpers():
    assert human_bytes(None) == "-" and human_bytes(512) == "512 B" and human_bytes(1536) == "1.5 KiB"
    assert human_age(None) == "never" and human_age(42) == "42s ago" and human_age(134) == "2m 14s ago"
    assert human_age(3 * 3600 + 120) == "3h 2m ago" and human_age(2 * 86400 + 3600) == "2d 1h ago"
