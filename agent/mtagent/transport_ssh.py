"""RouterOS CLI-over-SSH transport (needs the optional ``paramiko`` package).

Reads use ``:serialize to=json`` on ``print as-value`` output, so this transport needs a
RouterOS version that has ``:serialize`` (7.13 or newer). Writes use plain console
commands with every value double-quoted and escaped.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Callable, Dict, List, Optional

from .errors import ConnectError, RouterError
from .transport import Transport, check_id, check_menu, check_props

OK_MARK = "__MTA_OK__"


def ros_quote(value: str) -> str:
    """Quote a value for the RouterOS console: "…" with \\ " $ ? escaped."""
    s = str(value)
    if any(c in s for c in "\r\n\x00"):
        raise ValueError("value contains a control character")
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("?", "\\?")
    return '"' + s + '"'


def render_props(props: Dict[str, str]) -> str:
    return " ".join("%s=%s" % (k, ros_quote(v)) for k, v in check_props(props).items())


def _flatten(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, list):
        return ",".join(_flatten(x) for x in v)
    if v is None:
        return ""
    if isinstance(v, float) and v.is_integer():
        return str(int(v))  # :serialize prints numbers as 13231.000000 (RouterOS 7.24)
    return str(v)


def parse_serialized(text: str) -> Any:
    """Parse the JSON produced by ``:serialize to=json`` (tolerates CRLF / banners)."""
    t = text.replace("\r", "")
    starts = [i for i in (t.find("["), t.find("{")) if i != -1]
    if not starts:
        raise RouterError("could not parse router output: %s" % text.strip()[:200])
    t = t[min(starts):]
    end = max(t.rfind("]"), t.rfind("}"))
    try:
        data = json.loads(t[: end + 1])
    except ValueError:
        raise RouterError("could not parse router output: %s" % text.strip()[:200])
    if isinstance(data, dict):
        return {k: _flatten(v) for k, v in data.items()}
    return [{k: _flatten(v) for k, v in item.items()} if isinstance(item, dict) else item for item in data]


def openssh_fingerprint(key_bytes: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key_bytes).digest()).decode("ascii").rstrip("=")


class SshTransport(Transport):
    name = "ssh"

    def __init__(self, host: str, user: str, password: str = "", port: Optional[int] = None,
                 key_path: str = "", host_fingerprint: str = "", timeout: float = 20.0,
                 executor: Optional[Callable[[str], str]] = None):
        self.host = host
        self.port = int(port) if port else 22
        self.user = user
        self.password = password
        self.key_path = key_path
        self.host_fingerprint = (host_fingerprint or "").strip()
        self.timeout = timeout
        self._client = None
        self._executor = executor  # injected in tests
        self.peer_fingerprint = ""

    # ---------- low level ----------
    def _open(self) -> None:
        if self._executor is not None or self._client is not None:
            return
        try:
            import paramiko  # type: ignore
        except ImportError:
            raise ConnectError("SSH transport needs paramiko: pip install paramiko")

        class _Record(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):  # accept, verified below
                return

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(_Record())
        try:
            client.connect(self.host, port=self.port, username=self.user,
                           password=self.password or None,
                           key_filename=self.key_path or None,
                           allow_agent=False, look_for_keys=False,
                           timeout=self.timeout, banner_timeout=self.timeout, auth_timeout=self.timeout)
        except paramiko.AuthenticationException:
            raise ConnectError("SSH authentication failed — check user/password/key")
        except Exception as e:  # socket errors, SSHException …
            raise ConnectError("cannot connect to ssh://%s:%s — %s" % (self.host, self.port, e))
        key = client.get_transport().get_remote_server_key()
        self.peer_fingerprint = openssh_fingerprint(key.asbytes())
        want = self.host_fingerprint
        if want:
            ok = (want == self.peer_fingerprint or
                  want.replace(":", "").lower() == hashlib.sha256(key.asbytes()).hexdigest())
            if not ok:
                client.close()
                raise ConnectError("SSH host key mismatch: router presented %s" % self.peer_fingerprint)
        self._client = client

    def _exec(self, script: str) -> str:
        self._open()
        if self._executor is not None:
            return self._executor(script)
        try:
            stdin, stdout, stderr = self._client.exec_command(script, timeout=self.timeout)
            out = stdout.read().decode("utf-8", "replace")
            err = stderr.read().decode("utf-8", "replace")
        except Exception as e:  # paramiko SSHException, socket.timeout …
            raise ConnectError("SSH command failed: %s" % (e or type(e).__name__))
        return out + err

    def _checked(self, script: str) -> str:
        out = self._exec(script + '; :put "%s"' % OK_MARK)
        if OK_MARK not in out:
            raise RouterError("router rejected command: %s" % (out.strip()[:300] or "(no output)"))
        return out.split(OK_MARK)[0].strip()

    def _read(self, path: str) -> Any:
        out = self._checked(":put [:serialize to=json value=[/%s/print as-value]]" % path)
        return parse_serialized(out)

    # ---------- Transport API ----------
    def connect(self) -> Dict[str, str]:
        try:
            res = self._read("system/resource")
        except RouterError as e:
            raise ConnectError("SSH read failed (the SSH transport needs RouterOS >= 7.13 for :serialize; "
                               "use the REST transport otherwise): %s" % e)
        if isinstance(res, list):
            res = res[0] if res else {}
        ident = self._read("system/identity")
        if isinstance(ident, list):
            ident = ident[0] if ident else {}
        info = {
            "identity": ident.get("name", ""),
            "version": res.get("version", ""),
            "board": res.get("board-name", ""),
            "architecture": res.get("architecture-name", ""),
            "uptime": res.get("uptime", ""),
            "transport": "ssh",
        }
        if self.peer_fingerprint:
            info["ssh_fingerprint"] = self.peer_fingerprint
        return info

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None

    def list(self, menu: str) -> List[Dict[str, str]]:
        r = self._read(check_menu(menu))
        return [r] if isinstance(r, dict) else list(r)

    def get(self, menu: str) -> Dict[str, str]:
        r = self._read(check_menu(menu))
        if isinstance(r, list):
            return r[0] if r else {}
        return r

    def add(self, menu: str, props: Dict[str, str]) -> str:
        out = self._checked(":put [/%s/add %s]" % (check_menu(menu), render_props(props)))
        rid = out.strip().splitlines()[-1].strip() if out.strip() else ""
        try:
            return check_id(rid)
        except ValueError:
            raise RouterError("router did not return the id of the new %s item: %s" % (menu, out[:200]))

    def set(self, menu: str, item_id: Optional[str], props: Dict[str, str]) -> None:
        target = "" if item_id is None else " " + check_id(item_id)
        self._checked("/%s/set%s %s" % (check_menu(menu), target, render_props(props)))

    def remove(self, menu: str, item_id: str) -> None:
        self._checked("/%s/remove %s" % (check_menu(menu), check_id(item_id)))

    def run(self, command: str, props: Dict[str, str]) -> Any:
        rendered = render_props(props)
        return self._checked("/%s%s" % (check_menu(command), (" " + rendered) if rendered else ""))
