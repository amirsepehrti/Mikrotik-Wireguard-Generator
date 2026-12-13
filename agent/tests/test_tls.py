import shutil
import ssl
import subprocess

import pytest

from fake_routeros import FakeRestServer, FakeRouter
from mtagent.errors import ConnectError
from mtagent.transport_rest import RestTransport, probe_fingerprint

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not installed")


@pytest.fixture
def tls_router(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(crt), "-days", "1", "-subj", "/CN=router"], check=True, capture_output=True)
    router = FakeRouter()
    srv = FakeRestServer(router)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    with srv:
        yield srv.server_address[1]


def test_self_signed_https_works_and_reports_fingerprint(tls_router):
    t = RestTransport("127.0.0.1", "admin", "secret", port=tls_router)
    info = t.connect()
    assert len(info["tls_fingerprint"]) == 64
    assert info["tls_fingerprint"] == probe_fingerprint("127.0.0.1", tls_router)
    t.close()


def test_pinned_fingerprint(tls_router):
    fp = probe_fingerprint("127.0.0.1", tls_router)
    t = RestTransport("127.0.0.1", "admin", "secret", port=tls_router, fingerprint=":".join(
        fp[i:i + 2] for i in range(0, 64, 2)).upper())
    assert t.connect()["identity"] == "FakeRouter"
    t.close()
    bad = RestTransport("127.0.0.1", "admin", "secret", port=tls_router, fingerprint="00" * 32)
    with pytest.raises(ConnectError, match="fingerprint mismatch"):
        bad.connect()


def test_verify_tls_rejects_self_signed(tls_router):
    t = RestTransport("127.0.0.1", "admin", "secret", port=tls_router, verify_tls=True)
    with pytest.raises(ConnectError):
        t.connect()
