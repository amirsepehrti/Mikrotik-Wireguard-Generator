"""Exercise the real paramiko code path against a local SSH server backed by the fake router."""
import socket
import threading
import time

import pytest

paramiko = pytest.importorskip("paramiko")

from conftest import base_spec  # noqa: E402
from fake_routeros import FakeRouter, make_ssh_executor  # noqa: E402
from mtagent.errors import ConnectError  # noqa: E402
from mtagent.planner import Planner, apply  # noqa: E402
from mtagent.transport_ssh import SshTransport, openssh_fingerprint  # noqa: E402


class _Server(paramiko.ServerInterface):
    def __init__(self, executor, user, password):
        self.executor, self.user, self.password = executor, user, password
        self.event = threading.Event()

    def check_auth_password(self, username, password):
        ok = username == self.user and password == self.password
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        out = self.executor(command.decode("utf-8"))

        def reply():
            time.sleep(0.02)  # let the server acknowledge the exec request first
            channel.sendall(out.encode("utf-8"))
            channel.send_exit_status(0)
            channel.close()
        threading.Thread(target=reply, daemon=True).start()
        return True


@pytest.fixture
def ssh_router():
    router = FakeRouter()
    executor = make_ssh_executor(router)
    host_key = paramiko.RSAKey.generate(2048)
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(8)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = lsock.accept()
            except OSError:
                return
            t = paramiko.Transport(conn)
            t.add_server_key(host_key)
            try:
                t.start_server(server=_Server(executor, "admin", "secret"))
            except Exception:
                continue

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    yield router, lsock.getsockname()[1], openssh_fingerprint(host_key.asbytes())
    stop.set()
    lsock.close()


def test_real_paramiko_roundtrip(ssh_router):
    router, port, fp = ssh_router
    t = SshTransport("127.0.0.1", "admin", "secret", port=port, host_fingerprint=fp)
    info = t.connect()
    assert info["identity"] == "FakeRouter" and info["ssh_fingerprint"] == fp
    res = apply(t, base_spec(), backup=True)
    assert res["ok"], res
    assert len(router.lists["interface/wireguard/peers"]) == 2
    assert {i["action"] for i in Planner(t).plan(base_spec())["items"]} == {"skip"}
    t.close()


def test_wrong_host_key_is_refused(ssh_router):
    _, port, _ = ssh_router
    t = SshTransport("127.0.0.1", "admin", "secret", port=port, host_fingerprint="SHA256:AAAAAAAA")
    with pytest.raises(ConnectError, match="host key mismatch"):
        t.connect()


def test_wrong_password(ssh_router):
    _, port, _ = ssh_router
    with pytest.raises(ConnectError, match="authentication"):
        SshTransport("127.0.0.1", "admin", "nope", port=port).connect()
