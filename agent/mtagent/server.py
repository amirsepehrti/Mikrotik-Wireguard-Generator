"""Local HTTP server: serves the web UI (same origin → no CORS) + a small JSON API.

Security model:
  * binds to 127.0.0.1 by default;
  * Host header must be one of the agent's own names (blocks DNS rebinding);
  * /api/* POSTs need the header ``X-MTAgent: 1`` and JSON content type — a custom header
    forces a CORS pre-flight which this server never answers, so other web sites cannot
    drive the agent (CSRF);
  * a present Origin header must be the agent's own origin;
  * router credentials live only for the duration of one request and are never logged.
"""
from __future__ import annotations

import ipaddress
import json
import mimetypes
import os
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Tuple

from . import __version__
from .errors import AgentError, ConflictError, SpecError
from .planner import Planner, apply, public_plan
from .transport_rest import RestTransport
from .transport_ssh import SshTransport
from .wgstate import read_wireguard

MAX_BODY = 1 << 20
STATIC_ALLOW = ("index.html", "assets/", "vendor/", "favicon.ico")


def paramiko_available() -> bool:
    try:
        import paramiko  # noqa: F401
        return True
    except ImportError:
        return False


def make_transport(router: Dict[str, Any]):
    if not isinstance(router, dict):
        raise SpecError("missing 'router' object")
    host = str(router.get("host") or "").strip()
    if not host or any(c in host for c in "/ @?#"):
        raise SpecError("router host is missing or invalid")
    user = str(router.get("user") or "").strip()
    if not user:
        raise SpecError("router user is missing")
    password = str(router.get("password") or "")
    port = router.get("port") or None
    if port is not None:
        try:
            port = int(port)
            assert 1 <= port <= 65535
        except (ValueError, AssertionError):
            raise SpecError("router port is invalid")
    transport = router.get("transport") or "rest"
    if transport == "rest":
        return RestTransport(host, user, password, scheme=router.get("scheme") or "https", port=port,
                             verify_tls=bool(router.get("verify_tls")),
                             fingerprint=str(router.get("fingerprint") or ""))
    if transport == "ssh":
        return SshTransport(host, user, password, port=port, key_path=str(router.get("key_path") or ""),
                            host_fingerprint=str(router.get("fingerprint") or ""))
    raise SpecError("unknown transport %r (use rest or ssh)" % transport)


class AgentHandler(BaseHTTPRequestHandler):
    server_version = "mtagent/" + __version__
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    # ---------- plumbing ----------
    def log_message(self, fmt, *args):  # never log bodies (credentials)
        if not self.server.quiet:
            sys.stderr.write("[mtagent] %s %s\n" % (self.address_string(), fmt % args))

    def _send(self, code: int, body: bytes, ctype: str, extra: Dict[str, str] = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if code >= 400:
            # an early rejection may leave an unread request body on the socket: never reuse it
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, code: int, obj: Any):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        # hostname only: a published Docker port may differ from the listening port,
        # and DNS rebinding is about the name, not the port
        return host_name(self.headers.get("Host") or "") in self.server.allowed_names

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        # must be exactly this page's own origin (scheme://Host as the browser sent it)
        return origin.lower() == "%s://%s" % (self.server.scheme, (self.headers.get("Host") or "").lower())

    # ---------- GET: static UI + health ----------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._host_ok():
            return self._json(421, {"error": "unexpected Host header"})
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        if path == "/api/health":
            return self._json(200, {"ok": True, "agent": "mtagent", "version": __version__,
                                    "transports": ["rest"] + (["ssh"] if paramiko_available() else [])})
        if path.startswith("/api/"):
            return self._json(405, {"error": "use POST"})
        return self._static(path)

    def _static(self, path: str):
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        if ".." in rel.split("/") or "\\" in rel or not any(rel == a or (a.endswith("/") and rel.startswith(a))
                                                             for a in STATIC_ALLOW):
            return self._json(404, {"error": "not found"})
        full = os.path.realpath(os.path.join(self.server.web_root, rel))
        if not full.startswith(self.server.web_root + os.sep) or not os.path.isfile(full):
            return self._json(404, {"error": "not found"})
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        with open(full, "rb") as f:
            body = f.read()
        self._send(200, body, ctype)

    # ---------- POST: API ----------
    def do_OPTIONS(self):  # never satisfy a CORS pre-flight
        self._json(403, {"error": "cross-origin requests are not allowed"})

    def do_POST(self):
        if not self._host_ok():
            return self._json(421, {"error": "unexpected Host header"})
        if not self._origin_ok():
            return self._json(403, {"error": "cross-origin requests are not allowed"})
        if self.headers.get("X-MTAgent") != "1":
            return self._json(403, {"error": "missing X-MTAgent header"})
        if not (self.headers.get("Content-Type") or "").lower().startswith("application/json"):
            return self._json(415, {"error": "JSON body required"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length <= 0 or length > MAX_BODY:
            return self._json(413, {"error": "bad body size"})
        try:
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(req, dict):
                raise ValueError
        except ValueError:
            return self._json(400, {"error": "invalid JSON"})

        path = self.path.split("?", 1)[0]
        routes = {"/api/test": self._api_test, "/api/plan": self._api_plan, "/api/apply": self._api_apply,
                  "/api/wireguard": self._api_wireguard}
        fn = routes.get(path)
        if fn is None:
            return self._json(404, {"error": "unknown endpoint"})
        try:
            code, obj = fn(req)
        except ConflictError as e:
            code, obj = 409, {"error": str(e)}
        except SpecError as e:
            code, obj = 400, {"error": str(e)}
        except AgentError as e:
            code, obj = 502, {"error": str(e)}
        except ValueError as e:
            code, obj = 400, {"error": str(e)}
        except Exception as e:  # pragma: no cover - unexpected bug: report without credentials
            code, obj = 500, {"error": "internal error: %s" % type(e).__name__}
        self._json(code, obj)

    @staticmethod
    def _opts(req) -> Dict[str, bool]:
        o = req.get("options") or {}
        return {"backup": o.get("backup", True) is not False,
                "rollback_on_error": o.get("rollback_on_error", True) is not False,
                "place_before_drop": o.get("place_before_drop", True) is not False}

    def _api_test(self, req) -> Tuple[int, Any]:
        with make_transport(req.get("router")) as t:
            info = t.connect()
            wan = guess_wan(t)
            names = [x.get("name") for x in t.list("interface/wireguard")]
        return 200, {"ok": True, "router": info, "wan_guess": wan, "wireguard_interfaces": names}

    def _api_wireguard(self, req) -> Tuple[int, Any]:
        """Read-only: current WireGuard interfaces + peers (no private or preshared keys)."""
        with make_transport(req.get("router")) as t:
            info = t.connect()
            state = read_wireguard(t)
        return 200, {"ok": True, "router": info, "wireguard": state}

    def _api_plan(self, req) -> Tuple[int, Any]:
        with make_transport(req.get("router")) as t:
            info = t.connect()
            plan = Planner(t, place_before_drop=self._opts(req)["place_before_drop"]).plan(req.get("spec"))
        return 200, {"ok": True, "router": info, "plan": public_plan(plan)}

    def _api_apply(self, req) -> Tuple[int, Any]:
        if req.get("confirm") is not True:
            raise SpecError("apply needs \"confirm\": true")
        opts = self._opts(req)
        lines: List[str] = []
        with self.server.apply_lock, make_transport(req.get("router")) as t:
            info = t.connect()
            lines.append("connected to %s (RouterOS %s, %s) via %s" %
                         (info.get("identity"), info.get("version"), info.get("board"), info.get("transport")))
            res = apply(t, req.get("spec"), log=lines.append, **opts)
        res["router"] = info
        res["log"] = lines
        return (200 if res["ok"] else 502), res


def guess_wan(t) -> str:
    """Interface of the active IPv4 default route (best effort, '' if unknown)."""
    try:
        routes = t.list("ip/route")
    except Exception:
        return ""
    active = [r for r in routes if str(r.get("active", "")).lower() in ("true", "yes")]
    for r in active:
        if r.get("dst-address") != "0.0.0.0/0":
            continue
        gw = (r.get("immediate-gw") or r.get("gateway") or "").split(",")[0]
        if "%" in gw:
            return gw.split("%", 1)[1]
        try:
            gw_ip = ipaddress.ip_address(gw)
        except ValueError:
            if gw:
                return gw  # gateway is an interface (pppoe-out1 …)
            continue
        # gateway is an IP (SSH print has no immediate-gw): use the connected route that holds it
        for c in active:
            g = c.get("gateway") or ""
            try:
                if g and not g[0].isdigit() and gw_ip in ipaddress.ip_network(c.get("dst-address", ""), strict=False):
                    return g
            except ValueError:
                continue
    return ""


def host_name(value: str) -> str:
    """'Name:port' / '[v6]:port' → lower-case name."""
    v = value.strip().lower()
    if v.startswith("["):
        return v[1:v.find("]")] if "]" in v else v
    return v.rsplit(":", 1)[0] if v.count(":") == 1 else v


class AgentServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, host: str, port: int, web_root: str, quiet: bool = False, extra_hosts=(),
                 tls_cert: str = "", tls_key: str = ""):
        super().__init__((host, port), AgentHandler)
        self.web_root = os.path.realpath(web_root)
        self.quiet = quiet
        self.apply_lock = threading.Lock()
        self.scheme = "http"
        if tls_cert:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(tls_cert, tls_key or None)
            # handshake in the request thread, so a stalled client cannot block accept()
            self.socket = ctx.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)
            self.scheme = "https"
        names = {"127.0.0.1", "localhost", "::1"} | {host_name(h) for h in extra_hosts if h}
        if host not in ("0.0.0.0", "::", ""):
            names.add(host_name(host))
        self.allowed_names = names

    def handle_error(self, request, client_address):
        # TLS clients that reject the certificate, port scanners …: one line, no traceback
        if not self.quiet:
            exc = sys.exc_info()[1]
            sys.stderr.write("[mtagent] %s: %s\n" % (client_address[0], type(exc).__name__ if exc else "error"))


def default_web_root() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.realpath(os.path.join(here, "..", ".."))
