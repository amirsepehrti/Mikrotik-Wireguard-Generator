import pytest

from conftest import base_spec
from mtagent.errors import ConflictError, ConnectError, SpecError
from mtagent.planner import Planner, apply, validate_spec
from mtagent.transport_rest import RestTransport
from fake_routeros import FakeRestServer


def actions(plan):
    return [(i["kind"], i["action"]) for i in plan["items"]]


def test_connect_info(transport):
    info = transport.connect()
    assert info["identity"] == "FakeRouter"
    assert info["version"].startswith("7.16")


def test_plan_on_clean_router_creates_everything(transport):
    plan = Planner(transport).plan(base_spec())
    assert all(a == "create" for k, a in actions(plan) if k != "dns")
    assert ("dns", "update") in actions(plan)
    assert plan["summary"]["conflict"] == 0


def test_accept_rules_placed_before_first_drop(transport, router):
    plan = Planner(transport).plan(base_spec())
    inp = next(i for i in plan["items"] if i["props"].get("chain") == "input")
    drop_invalid = next(r for r in router.lists["ip/firewall/filter"] if r["comment"] == "defconf: drop invalid")
    assert inp["props"]["place-before"] == drop_invalid[".id"]
    apply(transport, base_spec(), backup=False)
    chain = [r["comment"] for r in router.lists["ip/firewall/filter"] if r["chain"] == "input"]
    assert chain.index("Allow WireGuard") < chain.index("defconf: drop invalid")


def test_place_before_can_be_disabled(transport, router):
    apply(transport, base_spec(), backup=False, place_before_drop=False)
    chain = [r["comment"] for r in router.lists["ip/firewall/filter"] if r["chain"] == "input"]
    assert chain[-1] == "Allow WireGuard"


def test_apply_then_replan_is_idempotent(transport, router):
    res = apply(transport, base_spec(), backup=True)
    assert res["ok"], res
    assert len(router.lists["interface/wireguard/peers"]) == 2
    assert router.single["ip/dns"]["allow-remote-requests"] == "true"
    assert router.backups and router.exports
    plan = Planner(transport).plan(base_spec())
    assert {a for _, a in actions(plan)} == {"skip"}
    res2 = apply(transport, base_spec())
    assert res2["ok"] and res2["applied"] == [] and res2["backup"] is None
    assert len(router.backups) == 1  # no backup when nothing changes


def test_adding_more_peers_later_only_adds_new_ones(transport, router):
    apply(transport, base_spec(peers=2), backup=False)
    plan = Planner(transport).plan(base_spec(peers=4))
    peers = [i["action"] for i in plan["items"] if i["kind"] == "wg-peer"]
    assert peers == ["skip", "skip", "create", "create"]
    apply(transport, base_spec(peers=4), backup=False)
    assert len(router.lists["interface/wireguard/peers"]) == 4


def test_peer_rename_is_an_update(transport, router):
    apply(transport, base_spec(), backup=False)
    spec = base_spec()
    spec["resources"][-1]["props"]["comment"] = "laptop"
    plan = Planner(transport).plan(spec)
    upd = [i for i in plan["items"] if i["action"] == "update"]
    assert len(upd) == 1 and upd[0]["changes"] == {"comment": ["wire-2", "laptop"]}
    apply(transport, spec, backup=False)
    assert router.lists["interface/wireguard/peers"][-1]["comment"] == "laptop"


def test_existing_interface_with_other_key_is_a_conflict(transport, router):
    router.add("interface/wireguard", {"name": "wg0", "listen-port": "13231", "private-key": "OTHER"})
    plan = Planner(transport).plan(base_spec())
    assert plan["items"][0]["action"] == "conflict"
    with pytest.raises(ConflictError):
        apply(transport, base_spec())
    assert router.backups == []  # nothing touched
    assert len(router.lists["interface/wireguard/peers"]) == 0


def test_ip_collision_with_foreign_peer_is_a_conflict(transport, router):
    router.add("interface/wireguard", {"name": "wg0", "listen-port": "13231",
                                       "private-key": "SERVERPRIVKEY0000000000000000000000000000000="})
    router.add("interface/wireguard/peers", {"interface": "wg0", "public-key": "SOMEONEELSE=",
                                             "allowed-address": "10.10.10.3/32", "comment": "phone"})
    plan = Planner(transport).plan(base_spec())
    bad = [i for i in plan["items"] if i["action"] == "conflict"]
    assert len(bad) == 1 and "phone" in bad[0]["reason"]


def test_address_on_other_interface_is_a_conflict(transport, router):
    router.add("ip/address", {"address": "10.10.10.1/24", "interface": "bridge"})
    plan = Planner(transport).plan(base_spec())
    assert ("ip-address", "conflict") in actions(plan)


def test_existing_server_mode_checks_public_key(transport, router):
    item = router.add("interface/wireguard", {"name": "wg0", "listen-port": "13231", "private-key": "K"})
    spec = {"resources": [{"kind": "wg-interface-check", "props": {"name": "wg0", "public-key": item["public-key"]}}]
            + base_spec()["resources"][-2:]}
    plan = Planner(transport).plan(spec)
    assert actions(plan) == [("wg-interface-check", "skip"), ("wg-peer", "create"), ("wg-peer", "create")]
    spec["resources"][0]["props"]["public-key"] = "WRONG="
    plan = Planner(transport).plan(spec)
    assert plan["items"][0]["action"] == "conflict"
    spec["resources"][0]["props"]["name"] = "wg9"
    assert Planner(transport).plan(spec)["items"][0]["action"] == "conflict"


def test_failure_rolls_back_everything(transport, router):
    before_filter = [dict(x) for x in router.lists["ip/firewall/filter"]]
    router.fail_add_after = 4
    res = apply(transport, base_spec(), backup=True)
    assert not res["ok"] and res["rolled_back"]
    assert "simulated failure" in res["error"]
    assert router.lists["interface/wireguard"] == []
    assert router.lists["ip/address"] == []
    assert router.lists["ip/firewall/filter"] == before_filter
    assert router.lists["ip/firewall/nat"] == []
    assert router.single["ip/dns"]["allow-remote-requests"] == "false"


def test_failure_without_rollback_keeps_partial_state(transport, router):
    router.fail_add_after = 2
    res = apply(transport, base_spec(), backup=False, rollback_on_error=False)
    assert not res["ok"] and not res["rolled_back"]
    assert len(router.lists["interface/wireguard"]) == 1


def test_disabled_identical_rule_is_reported_not_duplicated(transport, router):
    r = router.add("ip/firewall/filter", {"chain": "input", "action": "accept", "protocol": "udp", "dst-port": "13231"})
    r["disabled"] = "true"
    plan = Planner(transport).plan(base_spec())
    it = next(i for i in plan["items"] if i["props"].get("dst-port") == "13231")
    assert it["action"] == "skip" and "DISABLED" in it["reason"]


def test_narrower_existing_rule_does_not_count(transport, router):
    router.add("ip/firewall/filter", {"chain": "input", "action": "accept", "protocol": "udp",
                                      "dst-port": "13231", "src-address": "1.2.3.4"})
    plan = Planner(transport).plan(base_spec())
    it = next(i for i in plan["items"] if i["props"].get("dst-port") == "13231")
    assert it["action"] == "create"


def test_missing_wan_interface_warns(transport, router):
    spec = base_spec()
    for r in spec["resources"]:
        if r["kind"] == "firewall-nat":
            r["props"]["out-interface"] = "pppoe-out1"
    plan = Planner(transport).plan(spec)
    assert any("pppoe-out1" in w for w in plan["warnings"])


def test_spec_validation():
    with pytest.raises(SpecError):
        validate_spec({"resources": [{"kind": "nope", "props": {}}]})
    with pytest.raises(SpecError):
        validate_spec({"resources": [{"kind": "wg-peer", "props": {"interface": "wg0"}}]})
    dup = base_spec(peers=2)
    dup["resources"][-1]["props"]["allowed-address"] = dup["resources"][-2]["props"]["allowed-address"]
    with pytest.raises(SpecError):
        validate_spec(dup)
    with pytest.raises(SpecError):
        validate_spec({"resources": [{"kind": "dns", "props": {"bad key": "x"}}]})
    with pytest.raises(SpecError):
        validate_spec({"resources": [{"kind": "dns", "props": {"servers": "1.1.1.1\n/system reset"}}]})


def test_rest_bad_password(router):
    with FakeRestServer(router) as srv:
        t = RestTransport("127.0.0.1", "admin", "wrong", scheme="http", port=srv.server_address[1])
        with pytest.raises(ConnectError):
            t.connect()


def test_rest_unreachable():
    t = RestTransport("127.0.0.1", "admin", "x", scheme="http", port=1, timeout=2)
    with pytest.raises(ConnectError):
        t.connect()


def test_private_key_is_compared_after_clamping(transport, router):
    import base64
    raw = bytes(range(1, 33))  # deliberately not clamped
    unclamped = base64.b64encode(raw).decode()
    c = bytearray(raw)
    c[0] &= 248
    c[31] = (c[31] & 127) | 64
    # RouterOS stores the clamped form (seen on RouterOS 7.24.8)
    router.add("interface/wireguard", {"name": "wg0", "listen-port": "13231", "mtu": "1420",
                                       "private-key": base64.b64encode(bytes(c)).decode()})
    plan = Planner(transport).plan(base_spec(priv=unclamped))
    assert plan["items"][0]["action"] == "skip"


def test_masked_secrets_without_sensitive_policy(transport, router):
    # RouterOS returns ***** for keys when the user lacks the `sensitive` policy
    apply(transport, base_spec(), backup=False)
    router.lists["interface/wireguard"][0]["private-key"] = "*****"
    for p in router.lists["interface/wireguard/peers"]:
        p["preshared-key"] = "*****"
    assert {i["action"] for i in Planner(transport).plan(base_spec())["items"]} == {"skip"}


def test_backup_permission_error_stops_before_any_change(transport, router):
    from mtagent.errors import RouterError
    router.deny_backup = True  # RouterOS 7.24: user without the `test`/`policy` policies
    with pytest.raises(RouterError, match="'test' and 'policy'"):
        apply(transport, base_spec(), backup=True)
    assert router.lists["interface/wireguard"] == [] and router.lists["interface/wireguard/peers"] == []
