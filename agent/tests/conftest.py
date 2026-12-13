import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from fake_routeros import FakeRestServer, FakeRouter, make_ssh_executor  # noqa: E402
from mtagent.transport_rest import RestTransport  # noqa: E402
from mtagent.transport_ssh import SshTransport  # noqa: E402


def base_spec(peers=2, full=True, dns=True, iface="wg0", priv="SERVERPRIVKEY0000000000000000000000000000000="):
    res = [
        {"kind": "wg-interface", "props": {"name": iface, "listen-port": "13231", "mtu": "1420", "private-key": priv}},
        {"kind": "ip-address", "props": {"address": "10.10.10.1/24", "interface": iface, "comment": "WireGuard"}},
        {"kind": "firewall-filter", "props": {"chain": "input", "action": "accept", "protocol": "udp",
                                              "dst-port": "13231", "comment": "Allow WireGuard"}},
    ]
    if full:
        res.append({"kind": "firewall-nat", "props": {"chain": "srcnat", "action": "masquerade",
                                                      "src-address": "10.10.10.0/24", "out-interface": "ether1",
                                                      "comment": "WireGuard NAT"}})
        res.append({"kind": "firewall-filter", "props": {"chain": "forward", "action": "accept",
                                                         "src-address": "10.10.10.0/24",
                                                         "comment": "Allow WireGuard forward"}})
    if dns:
        res.append({"kind": "dns", "props": {"allow-remote-requests": "yes"}})
    for i in range(peers):
        res.append({"kind": "wg-peer", "props": {"interface": iface, "public-key": "CLIENTPUB%02d=" % i,
                                                 "preshared-key": "PSK%02d=" % i,
                                                 "allowed-address": "10.10.10.%d/32" % (i + 2),
                                                 "comment": "wire-%d" % (i + 1)}})
    return {"resources": res}


@pytest.fixture
def router():
    return FakeRouter()


@pytest.fixture(params=["rest", "ssh"])
def transport(request, router):
    if request.param == "rest":
        with FakeRestServer(router) as srv:
            t = RestTransport("127.0.0.1", "admin", "secret", scheme="http", port=srv.server_address[1])
            yield t
            t.close()
    else:
        yield SshTransport("fake", "admin", "secret", executor=make_ssh_executor(router))


@pytest.fixture
def spec():
    return base_spec
