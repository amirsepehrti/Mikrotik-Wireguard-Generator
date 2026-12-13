import pytest

from fake_routeros import FakeRouter, make_ssh_executor
from mtagent.errors import RouterError
from mtagent.transport_ssh import SshTransport, parse_serialized, render_props, ros_quote


def test_quote_escapes_script_metacharacters():
    assert ros_quote('a"b') == '"a\\"b"'
    assert ros_quote("$(x)") == '"\\$(x)"'
    assert ros_quote("a\\b?") == '"a\\\\b\\?"'
    with pytest.raises(ValueError):
        ros_quote("a\nb")


def test_render_props_rejects_bad_keys():
    assert render_props({"comment": "x y", "disabled": False}) == 'comment="x y" disabled="no"'
    with pytest.raises(ValueError):
        render_props({"comment; /system reset": "x"})


def test_parse_serialized_flattens_types():
    out = '\r\n[{".id":"*1","name":"wg0","listen-port":13231,"running":true,"allowed-address":["a","b"]}]\r\n'
    assert parse_serialized(out) == [{".id": "*1", "name": "wg0", "listen-port": "13231",
                                      "running": "true", "allowed-address": "a,b"}]
    with pytest.raises(RouterError):
        parse_serialized("syntax error")


def test_hostile_comment_is_stored_verbatim():
    router = FakeRouter()
    ex = make_ssh_executor(router)
    t = SshTransport("fake", "u", executor=ex)
    t.add("interface/wireguard", {"name": "wg0", "listen-port": "1", "private-key": "k"})
    evil = 'x"; /system reset-configuration; :put "'
    t.add("interface/wireguard/peers", {"interface": "wg0", "public-key": "P=", "allowed-address": "10.0.0.2/32",
                                        "comment": evil})
    assert router.lists["interface/wireguard/peers"][0]["comment"] == evil


def test_router_error_is_raised():
    router = FakeRouter()
    t = SshTransport("fake", "u", executor=make_ssh_executor(router))
    with pytest.raises(RouterError):
        t.add("interface/wireguard/peers", {"interface": "missing", "public-key": "P=", "allowed-address": "1.1.1.1/32"})


def test_ssh_without_paramiko_or_host_reports_clearly(monkeypatch):
    import builtins
    real = builtins.__import__

    def fake_import(name, *a, **k):
        if name == "paramiko":
            raise ImportError
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", fake_import)
    from mtagent.errors import ConnectError
    with pytest.raises(ConnectError, match="paramiko"):
        SshTransport("127.0.0.1", "u", "p").connect()


def test_serialize_float_numbers_are_normalised():
    # RouterOS 7.24.8 prints integers as 13231.000000 in :serialize output
    assert parse_serialized('[{"dst-port":13231.000000,"ratio":1.5}]') == [{"dst-port": "13231", "ratio": "1.5"}]
