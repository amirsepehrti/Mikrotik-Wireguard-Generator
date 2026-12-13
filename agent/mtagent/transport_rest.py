"""RouterOS v7 REST API transport (stdlib only).

Mapping (RouterOS docs, "REST API"):
  GET    /rest/<menu>            -> list items (or the object of a single-object menu)
  PUT    /rest/<menu>            -> add item, returns the created item (with .id)
  PATCH  /rest/<menu>/<id>       -> set
  DELETE /rest/<menu>/<id>       -> remove
  POST   /rest/<menu>/<command>  -> any console command (add with place-before, ip/dns/set …)
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import socket
import ssl
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from .errors import ConnectError, RouterError
from .transport import Transport, check_id, check_menu, check_props


def normalize_fingerprint(fp: str) -> str:
    return "".join(ch for ch in (fp or "").lower() if ch in "0123456789abcdef")


class RestTransport(Transport):
    name = "rest"

    def __init__(self, host: str, user: str, password: str, scheme: str = "https",
                 port: Optional[int] = None, verify_tls: bool = False,
                 fingerprint: str = "", timeout: float = 20.0):
        if scheme not in ("https", "http"):
            raise ValueError("scheme must be https or http")
        self.host = host
        self.scheme = scheme
        self.port = int(port) if port else (443 if scheme == "https" else 80)
        self.verify_tls = bool(verify_tls)
        self.fingerprint = normalize_fingerprint(fingerprint)
        if fingerprint and len(self.fingerprint) != 64:
            raise ValueError("TLS fingerprint must be a SHA-256 hex digest (64 hex chars)")
        self.timeout = timeout
        token = base64.b64encode(("%s:%s" % (user, password)).encode("utf-8")).decode("ascii")
        self._auth = "Basic " + token
        self._conn: Optional[http.client.HTTPConnection] = None
        self.peer_fingerprint = ""

    # ---------- low level ----------
    def _new_conn(self) -> http.client.HTTPConnection:
        if self.scheme == "http":
            return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        if self.verify_tls and not self.fingerprint:
            ctx = ssl.create_default_context()
        else:
            # self-signed router cert: trust is established by the pinned fingerprint
            # (when given) after the handshake, not by a CA chain
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ctx)

    def _ensure_conn(self) -> http.client.HTTPConnection:
        if self._conn is None:
            conn = self._new_conn()
            try:
                conn.connect()
            except (OSError, ssl.SSLError) as e:
                raise ConnectError("cannot connect to %s://%s:%s — %s" % (self.scheme, self.host, self.port, e))
            try:  # headers and body go out in separate writes; avoid the Nagle/delayed-ACK stall
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            if self.scheme == "https":
                der = conn.sock.getpeercert(binary_form=True) or b""
                self.peer_fingerprint = hashlib.sha256(der).hexdigest()
                if self.fingerprint and self.peer_fingerprint != self.fingerprint:
                    conn.close()
                    raise ConnectError("TLS fingerprint mismatch: router presented sha256 %s" % self.peer_fingerprint)
            self._conn = conn
        return self._conn

    def _request(self, method: str, path: str, body: Any = None) -> Any:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Authorization": self._auth, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        last_exc: Optional[Exception] = None
        for attempt in range(2):  # one transparent reconnect for a stale keep-alive socket
            conn = self._ensure_conn()
            try:
                conn.request(method, path, body=data, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                break
            except (http.client.HTTPException, OSError) as e:
                last_exc = e
                self.close()
                if attempt == 1:
                    raise ConnectError("connection to router lost: %s" % e)
        else:  # pragma: no cover
            raise ConnectError("connection to router lost: %s" % last_exc)

        text = raw.decode("utf-8", "replace")
        if resp.status == 401:
            raise ConnectError("authentication failed (HTTP 401) — check user/password and the user's policy")
        if resp.status >= 400:
            detail = text
            try:
                j = json.loads(text)
                detail = j.get("detail") or j.get("message") or text
            except ValueError:
                pass
            raise RouterError("%s %s -> HTTP %s: %s" % (method, path, resp.status, str(detail)[:300]))
        if not text.strip():
            return None
        try:
            return json.loads(text)
        except ValueError:
            raise RouterError("%s %s -> non-JSON reply (is this really the RouterOS REST API?)" % (method, path))

    @staticmethod
    def _path(menu: str, *parts: str) -> str:
        p = "/rest/" + check_menu(menu)
        for part in parts:
            p += "/" + quote(part, safe="*")
        return p

    # ---------- Transport API ----------
    def connect(self) -> Dict[str, str]:
        res = self._request("GET", "/rest/system/resource")
        ident = self._request("GET", "/rest/system/identity")
        if not isinstance(res, dict):
            raise RouterError("unexpected /system/resource reply")
        info = {
            "identity": (ident or {}).get("name", "") if isinstance(ident, dict) else "",
            "version": res.get("version", ""),
            "board": res.get("board-name", ""),
            "architecture": res.get("architecture-name", ""),
            "uptime": res.get("uptime", ""),
            "transport": "rest",
        }
        if self.peer_fingerprint:
            info["tls_fingerprint"] = self.peer_fingerprint
        return info

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def list(self, menu: str) -> List[Dict[str, str]]:
        r = self._request("GET", self._path(menu))
        if isinstance(r, dict):
            return [r]
        return list(r or [])

    def get(self, menu: str) -> Dict[str, str]:
        r = self._request("GET", self._path(menu))
        if isinstance(r, list):
            return r[0] if r else {}
        return r or {}

    def add(self, menu: str, props: Dict[str, str]) -> str:
        props = check_props(props)
        if "place-before" in props:
            # the console "add" command understands place-before
            r = self._request("POST", self._path(menu, "add"), props)
        else:
            r = self._request("PUT", self._path(menu), props)
        if isinstance(r, dict):
            rid = r.get(".id") or r.get("ret")
            if rid:
                return str(rid)
        raise RouterError("router did not return the id of the new %s item" % menu)

    def set(self, menu: str, item_id: Optional[str], props: Dict[str, str]) -> None:
        props = check_props(props)
        if item_id is None:
            self._request("POST", self._path(menu, "set"), props)
        else:
            self._request("PATCH", self._path(menu, check_id(item_id)), props)

    def remove(self, menu: str, item_id: str) -> None:
        self._request("DELETE", self._path(menu, check_id(item_id)))

    def run(self, command: str, props: Dict[str, str]) -> Any:
        return self._request("POST", self._path(command), check_props(props))


def probe_fingerprint(host: str, port: int = 443, timeout: float = 10.0) -> str:
    """Return the SHA-256 fingerprint of the router's HTTPS certificate (for pinning)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return hashlib.sha256(tls.getpeercert(binary_form=True) or b"").hexdigest()
