import http.client
import json
import os
import threading

import pytest

from conftest import base_spec
from fake_routeros import FakeRestServer, FakeRouter
from mtagent.server import AgentServer

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", ".."))


@pytest.fixture
def env():
    router = FakeRouter()
    with FakeRestServer(router) as rsrv:
        agent = AgentServer("127.0.0.1", 0, ROOT, quiet=True)
        th = threading.Thread(target=agent.serve_forever, daemon=True)
        th.start()
        port = agent.server_address[1]
        creds = {"transport": "rest", "scheme": "http", "host": "127.0.0.1", "port": rsrv.server_address[1],
                 "user": "admin", "password": "secret"}
        yield router, port, creds
        agent.shutdown()
        agent.server_close()


def req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h = {"X-MTAgent": "1", "Content-Type": "application/json"}
    if headers is not None:
        h = headers
    data = None if body is None else json.dumps(body).encode()
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    raw = r.read()
    c.close()
    try:
        return r.status, json.loads(raw), r
    except ValueError:
        return r.status, raw, r


def test_serves_ui_and_health(env):
    _, port, _ = env
    st, body, r = req(port, "GET", "/", headers={})
    assert st == 200 and b"WireGuard" in body and r.getheader("X-Frame-Options") == "DENY"
    st, body, _ = req(port, "GET", "/assets/js/app.js", headers={})
    assert st == 200
    st, body, _ = req(port, "GET", "/api/health", headers={})
    assert st == 200 and body["ok"] and "rest" in body["transports"]


@pytest.mark.parametrize("path", ["/agent/mtagent/server.py", "/.git/config", "/assets/../.git/config",
                                  "/assets/%2e%2e/.git/config", "/README.md"])
def test_static_is_restricted(env, path):
    _, port, _ = env
    st, _, _ = req(port, "GET", path, headers={})
    assert st == 404


def test_rejects_foreign_host_header(env):
    _, port, creds = env
    st, _, _ = req(port, "GET", "/", headers={"Host": "evil.example:%d" % port})
    assert st == 421
    st, _, _ = req(port, "POST", "/api/test", {"router": creds},
                   headers={"Host": "evil.example", "X-MTAgent": "1", "Content-Type": "application/json"})
    assert st == 421


def test_csrf_protections(env):
    _, port, creds = env
    st, _, _ = req(port, "POST", "/api/test", {"router": creds}, headers={"Content-Type": "application/json"})
    assert st == 403
    st, _, _ = req(port, "POST", "/api/test", {"router": creds},
                   headers={"X-MTAgent": "1", "Content-Type": "text/plain"})
    assert st == 415
    st, _, _ = req(port, "POST", "/api/test", {"router": creds},
                   headers={"X-MTAgent": "1", "Content-Type": "application/json", "Origin": "https://evil.example"})
    assert st == 403
    st, _, _ = req(port, "OPTIONS", "/api/test", headers={"Origin": "https://evil.example"})
    assert st == 403
    st, _, _ = req(port, "POST", "/api/test", {"router": creds},
                   headers={"X-MTAgent": "1", "Content-Type": "application/json",
                            "Origin": "http://127.0.0.1:%d" % port})
    assert st == 200


def test_api_test_reports_router_and_wan(env):
    _, port, creds = env
    st, body, _ = req(port, "POST", "/api/test", {"router": creds})
    assert st == 200, body
    assert body["router"]["identity"] == "FakeRouter" and body["wan_guess"] == "ether1"


def test_api_plan_redacts_secrets(env):
    _, port, creds = env
    st, body, _ = req(port, "POST", "/api/plan", {"router": creds, "spec": base_spec()})
    assert st == 200, body
    text = json.dumps(body)
    assert "SERVERPRIVKEY0000" not in text and "PSK00=" not in text
    assert body["plan"]["summary"]["create"] >= 5


def test_api_apply_flow(env):
    router, port, creds = env
    st, body, _ = req(port, "POST", "/api/apply", {"router": creds, "spec": base_spec()})
    assert st == 400  # confirm missing
    st, body, _ = req(port, "POST", "/api/apply", {"router": creds, "spec": base_spec(), "confirm": True})
    assert st == 200 and body["ok"], body
    assert body["backup"] and router.backups
    assert len(router.lists["interface/wireguard/peers"]) == 2
    assert "secret" not in json.dumps(body)
    st, body, _ = req(port, "POST", "/api/apply", {"router": creds, "spec": base_spec(), "confirm": True})
    assert st == 200 and body["applied"] == []


def test_api_apply_conflict_is_409(env):
    router, port, creds = env
    router.add("interface/wireguard", {"name": "wg0", "listen-port": "51820", "private-key": "OTHER"})
    st, body, _ = req(port, "POST", "/api/apply", {"router": creds, "spec": base_spec(), "confirm": True})
    assert st == 409 and "conflict" in body["error"]
    assert router.backups == []


def test_api_errors(env):
    _, port, creds = env
    bad = dict(creds, password="nope")
    st, body, _ = req(port, "POST", "/api/test", {"router": bad})
    assert st == 502 and "authentication" in body["error"]
    st, body, _ = req(port, "POST", "/api/test", {"router": dict(creds, host="a/b")})
    assert st == 400
    st, body, _ = req(port, "POST", "/api/plan", {"router": creds, "spec": {"resources": [{"kind": "x"}]}})
    assert st == 400
    st, body, _ = req(port, "POST", "/api/nope", {"router": creds})
    assert st == 404


def test_guess_wan_variants():
    from mtagent.server import guess_wan

    class T:
        def __init__(self, routes):
            self.routes = routes

        def list(self, menu):
            return self.routes
    # REST style (immediate-gw present)
    assert guess_wan(T([{"dst-address": "0.0.0.0/0", "active": "true", "gateway": "10.0.2.2",
                         "immediate-gw": "10.0.2.2%ether1"}])) == "ether1"
    # SSH :serialize style (no immediate-gw) — seen on RouterOS 7.24.8
    assert guess_wan(T([{"dst-address": "0.0.0.0/0", "active": "true", "gateway": "10.0.2.2"},
                        {"dst-address": "10.0.2.0/24", "active": "true", "gateway": "ether1"}])) == "ether1"
    # PPPoE: interface as gateway
    assert guess_wan(T([{"dst-address": "0.0.0.0/0", "active": "true", "gateway": "pppoe-out1"}])) == "pppoe-out1"
    assert guess_wan(T([])) == ""
