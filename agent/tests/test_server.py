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


def test_host_name_parsing():
    from mtagent.server import host_name
    assert host_name("127.0.0.1:9000") == "127.0.0.1"
    assert host_name("LXC-Agent.lan") == "lxc-agent.lan"
    assert host_name("[::1]:8765") == "::1"
    assert host_name("::1") == "::1"


def test_published_port_may_differ(env):
    # docker run -p 127.0.0.1:9000:8765 → the browser sends Host: 127.0.0.1:9000
    _, port, creds = env
    st, _, _ = req(port, "GET", "/", headers={"Host": "127.0.0.1:9000"})
    assert st == 200
    st, _, _ = req(port, "POST", "/api/test", {"router": creds},
                   headers={"Host": "127.0.0.1:9000", "Origin": "http://127.0.0.1:9000",
                            "X-MTAgent": "1", "Content-Type": "application/json"})
    assert st == 200
    # an Origin that is not exactly this page (other port / scheme) is refused
    for origin in ("http://127.0.0.1:8080", "https://127.0.0.1:9000"):
        st, _, _ = req(port, "POST", "/api/test", {"router": creds},
                       headers={"Host": "127.0.0.1:9000", "Origin": origin,
                                "X-MTAgent": "1", "Content-Type": "application/json"})
        assert st == 403, origin


def test_extra_allowed_host_and_tls(tmp_path):
    import shutil
    import ssl
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt),
                    "-days", "1", "-subj", "/CN=agent"], check=True, capture_output=True)
    router = FakeRouter()
    with FakeRestServer(router) as rsrv:
        agent = AgentServer("127.0.0.1", 0, ROOT, quiet=True, extra_hosts=["wg-agent.lan"],
                            tls_cert=str(crt), tls_key=str(key))
        threading.Thread(target=agent.serve_forever, daemon=True).start()
        port = agent.server_address[1]
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            def call(headers, body=None, path="/api/test"):
                c = http.client.HTTPSConnection("127.0.0.1", port, timeout=10, context=ctx)
                c.request("POST" if body else "GET", path, body=json.dumps(body).encode() if body else None,
                          headers=headers)
                r = c.getresponse()
                r.read()
                c.close()
                return r.status
            creds = {"transport": "rest", "scheme": "http", "host": "127.0.0.1", "port": rsrv.server_address[1],
                     "user": "admin", "password": "secret"}
            h = {"Host": "wg-agent.lan:8443", "Origin": "https://wg-agent.lan:8443", "X-MTAgent": "1",
                 "Content-Type": "application/json"}
            assert call(h, {"router": creds}) == 200
            assert call({"Host": "evil.lan:8443"}, path="/") == 421
            assert call(dict(h, Origin="http://wg-agent.lan:8443"), {"router": creds}) == 403  # wrong scheme
        finally:
            agent.shutdown()
            agent.server_close()


def test_api_wireguard_read_only(env):
    router, port, creds = env
    st, body, _ = req(port, "POST", "/api/apply", {"router": creds, "spec": base_spec(peers=2), "confirm": True,
                                                   "options": {"backup": False}})
    assert st == 200 and body["ok"]
    before = json.dumps(router.lists, sort_keys=True)
    st, body, _ = req(port, "POST", "/api/wireguard", {"router": creds})
    assert st == 200 and body["ok"] and body["router"]["identity"] == "FakeRouter"
    wg = body["wireguard"]
    assert [i["name"] for i in wg["interfaces"]] == ["wg0"] and len(wg["interfaces"][0]["peers"]) == 2
    raw = json.dumps(body)
    assert "private-key" not in raw and "preshared-key" not in raw and "PSK0" not in raw
    assert json.dumps(router.lists, sort_keys=True) == before  # nothing changed on the router
    # same CSRF rules as the other endpoints
    st, _, _ = req(port, "POST", "/api/wireguard", {"router": creds}, headers={"Content-Type": "application/json"})
    assert st == 403
    creds_bad = dict(creds, password="wrong")
    st, body, _ = req(port, "POST", "/api/wireguard", {"router": creds_bad})
    assert st == 502 and "secret" not in json.dumps(body)
