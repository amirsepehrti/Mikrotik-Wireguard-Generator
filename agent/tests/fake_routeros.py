"""A small in-memory RouterOS imitation for tests: REST API server + SSH CLI executor.

Only the menus the agent touches are modelled. It mimics RouterOS behaviour that matters
to the planner: string values, "true"/"false" booleans, ".id" = "*N", duplicate-name
errors, place-before ordering, single-object menus (ip/dns).
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtagent.planner import clamp_key
from mtagent.x25519 import public_from_private

LIST_MENUS = ("interface", "interface/wireguard", "interface/wireguard/peers", "ip/address",
              "ip/firewall/filter", "ip/firewall/nat", "ip/route")
SINGLE_MENUS = ("ip/dns", "system/resource", "system/identity")


class RouterError(Exception):
    pass


class FakeRouter:
    def __init__(self, user="admin", password="secret", default_config=True):
        self.user, self.password = user, password
        self.lock = threading.RLock()
        self.next_id = 1
        self.lists = {m: [] for m in LIST_MENUS}
        self.single = {
            "ip/dns": {"servers": "", "allow-remote-requests": "false"},
            "system/resource": {"version": "7.16.1 (stable)", "board-name": "FAKE-CHR",
                                "architecture-name": "x86_64", "uptime": "1h"},
            "system/identity": {"name": "FakeRouter"},
        }
        self.backups, self.exports, self.calls = [], [], []
        self.fail_add_after = None  # int: number of successful adds before failing
        self.adds = 0
        for name in ("ether1", "ether2", "bridge"):
            self._append("interface", {"name": name, "type": "ether"})
        if default_config:
            self._append("ip/route", {"dst-address": "0.0.0.0/0", "gateway": "203.0.113.1",
                                      "immediate-gw": "203.0.113.1%ether1", "active": "true", "dynamic": "true"})
            for r in ({"chain": "input", "action": "accept", "connection-state": "established,related,untracked",
                       "comment": "defconf: accept established,related,untracked"},
                      {"chain": "input", "action": "drop", "connection-state": "invalid", "comment": "defconf: drop invalid"},
                      {"chain": "input", "action": "accept", "protocol": "icmp", "comment": "defconf: accept ICMP"},
                      {"chain": "input", "action": "drop", "in-interface-list": "!LAN",
                       "comment": "defconf: drop all not coming from LAN"},
                      {"chain": "forward", "action": "drop", "connection-state": "invalid",
                       "comment": "defconf: drop invalid"}):
                self._append("ip/firewall/filter", dict(r))

    # ---------- model ----------
    def _new_id(self):
        i = "*%X" % self.next_id
        self.next_id += 1
        return i

    def _append(self, menu, props):
        item = {".id": self._new_id()}
        item.update(props)
        if menu.startswith("ip/firewall"):
            item.setdefault("disabled", "false")
            item.setdefault("dynamic", "false")
        self.lists[menu].append(item)
        return item

    def find(self, menu, item_id):
        for it in self.lists[menu]:
            if it[".id"] == item_id:
                return it
        raise RouterError("no such item")

    def add(self, menu, props):
        with self.lock:
            if menu not in self.lists:
                raise RouterError("no such command")
            if self.fail_add_after is not None and self.adds >= self.fail_add_after:
                raise RouterError("simulated failure")
            props = dict(props)
            before = props.pop("place-before", None)
            if menu == "interface/wireguard":
                if any(x["name"] == props.get("name") for x in self.lists[menu]):
                    raise RouterError("failure: already have interface with such name")
                priv = props.get("private-key", "")
                pub = public_from_private(priv)
                if pub is None:  # tests may use placeholder keys
                    pub = "PUB" + hashlib.sha256(priv.encode()).hexdigest()[:40] + "="
                else:  # like RouterOS: store the clamped private key
                    props["private-key"] = clamp_key(priv)
                props["public-key"] = pub
                props.setdefault("mtu", "1420")
                props.setdefault("disabled", "false")
                props["running"] = "true"
            if menu == "interface/wireguard/peers":
                if not any(x["name"] == props.get("interface") for x in self.lists["interface/wireguard"]):
                    raise RouterError("input does not match any value of interface")
                if any(x["public-key"] == props.get("public-key") and x["interface"] == props.get("interface")
                       for x in self.lists[menu]):
                    raise RouterError("failure: peer with such public key already exists")
            if menu == "ip/address":
                net = props.get("address", "")
                props.setdefault("network", net.split("/")[0])
            item = self._append(menu, props)
            if before is not None:
                self.lists[menu].remove(item)
                idx = next(i for i, x in enumerate(self.lists[menu]) if x[".id"] == before)
                self.lists[menu].insert(idx, item)
            self.adds += 1
            return item

    def set(self, menu, item_id, props):
        with self.lock:
            if item_id is None:
                if menu not in self.single:
                    raise RouterError("no such command")
                target = self.single[menu]
            else:
                target = self.find(menu, item_id)
            for k, v in props.items():
                if v in ("yes", "no") and (k in ("allow-remote-requests", "disabled")):
                    v = "true" if v == "yes" else "false"
                target[k] = v

    def remove(self, menu, item_id):
        with self.lock:
            self.lists[menu].remove(self.find(menu, item_id))

    def run(self, command, props):
        with self.lock:
            self.calls.append((command, dict(props)))
            if command == "system/backup/save":
                if getattr(self, "deny_backup", False):
                    raise RouterError("not enough permissions (9)")
                self.backups.append(props.get("name"))
                return []
            if command == "export":
                self.exports.append(props.get("file"))
                return []
            if command.endswith("/set"):
                self.set(command[: -len("/set")], None, props)
                return []
            if command.endswith("/add"):
                return {"ret": self.add(command[: -len("/add")], props)[".id"]}
            raise RouterError("no such command")

    def read(self, menu):
        with self.lock:
            if menu in self.single:
                return dict(self.single[menu])
            if menu in self.lists:
                return [dict(x) for x in self.lists[menu]]
            raise RouterError("no such command prefix")


# ---------------------------------------------------------------- REST server
class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *a):
        pass

    def _reply(self, code, obj):
        body = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _auth(self):
        r = self.server.router
        want = "Basic " + base64.b64encode(("%s:%s" % (r.user, r.password)).encode()).decode()
        if self.headers.get("Authorization") != want:
            self._reply(401, {"error": 401, "message": "Unauthorized"})
            return False
        return True

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def _split(self):
        p = self.path.split("?")[0]
        assert p.startswith("/rest/")
        parts = p[len("/rest/"):].split("/")
        if parts and parts[-1].startswith("*"):
            return "/".join(parts[:-1]), parts[-1]
        return "/".join(parts), None

    def _wrap(self, fn):
        if not self._auth():
            return
        try:
            code, obj = fn()
        except RouterError as e:
            code, obj = 400, {"error": 400, "message": "Bad Request", "detail": str(e)}
        self._reply(code, obj)

    def do_GET(self):
        def fn():
            menu, item_id = self._split()
            if item_id:
                return 200, self.server.router.find(menu, item_id)
            return 200, self.server.router.read(menu)
        self._wrap(fn)

    def do_PUT(self):
        self._wrap(lambda: (201, self.server.router.add(self._split()[0], self._body())))

    def do_PATCH(self):
        def fn():
            menu, item_id = self._split()
            self.server.router.set(menu, item_id, self._body())
            return 200, self.server.router.find(menu, item_id)
        self._wrap(fn)

    def do_DELETE(self):
        def fn():
            menu, item_id = self._split()
            self.server.router.remove(menu, item_id)
            return 204, None
        self._wrap(fn)

    def do_POST(self):
        self._wrap(lambda: (200, self.server.router.run(self._split()[0], self._body())))


class FakeRestServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # keep test output quiet (TLS probes etc.)
        pass

    def __init__(self, router):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.router = router
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.shutdown()
        self.server_close()


# ---------------------------------------------------------------- SSH executor
_PROP = re.compile(r'([a-z0-9.-]+)="((?:[^"\\]|\\.)*)"')
OK = '; :put "__MTA_OK__"'


def _unescape(v):
    return re.sub(r"\\(.)", r"\1", v)


def _props(text):
    return {k: _unescape(v) for k, v in _PROP.findall(text)}


def _ser(value):
    """Mimic :serialize to=json (booleans/numbers become JSON types)."""
    def conv(v):
        if v in ("true", "false"):
            return v == "true"
        if re.fullmatch(r"\d+", v or ""):
            return int(v)
        return v
    if isinstance(value, dict):
        return json.dumps({k: conv(v) for k, v in value.items()})
    return json.dumps([{k: conv(v) for k, v in x.items()} for x in value])


def make_ssh_executor(router):
    commands = []

    def run(script):
        commands.append(script)
        if not script.endswith(OK):
            return "bad command name"
        cmd = script[: -len(OK)]
        try:
            m = re.fullmatch(r":put \[:serialize to=json value=\[/([a-z0-9/-]+)/print as-value\]\]", cmd)
            if m:
                return _ser(router.read(m.group(1))) + "\r\n__MTA_OK__\r\n"
            m = re.fullmatch(r":put \[/([a-z0-9/-]+)/add (.*)\]", cmd)
            if m:
                return router.add(m.group(1), _props(m.group(2)))[".id"] + "\r\n__MTA_OK__\r\n"
            m = re.fullmatch(r"/([a-z0-9/-]+)/set (\*[0-9A-F]+) (.*)", cmd)
            if m:
                router.set(m.group(1), m.group(2), _props(m.group(3)))
                return "__MTA_OK__\r\n"
            m = re.fullmatch(r"/([a-z0-9/-]+)/set (.*)", cmd)
            if m:
                router.set(m.group(1), None, _props(m.group(2)))
                return "__MTA_OK__\r\n"
            m = re.fullmatch(r"/([a-z0-9/-]+)/remove (\*[0-9A-F]+)", cmd)
            if m:
                router.remove(m.group(1), m.group(2))
                return "__MTA_OK__\r\n"
            m = re.fullmatch(r"/(system/backup/save|export) (.*)", cmd)
            if m:
                router.run(m.group(1), _props(m.group(2)))
                return "__MTA_OK__\r\n"
        except RouterError as e:
            return "failure: %s\r\n" % e
        return "syntax error (line 1 column 1)\r\n"

    run.commands = commands
    return run
