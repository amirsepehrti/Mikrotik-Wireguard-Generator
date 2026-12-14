"""Read-only snapshot of the router's current WireGuard setup.

Nothing secret leaves this module: interface/peer private keys and preshared keys are
never copied into the result (only whether a preshared key is set).
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional

from .planner import is_masked
from .transport import Transport

# fields that are safe to show (everything else, e.g. private-key / preshared-key, is dropped)
IFACE_FIELDS = ("name", "listen-port", "mtu", "public-key", "running", "disabled", "comment")
PEER_FIELDS = ("interface", "name", "comment", "public-key", "allowed-address", "endpoint-address",
               "endpoint-port", "current-endpoint-address", "current-endpoint-port", "persistent-keepalive",
               "disabled", "responder", "client-address", "client-dns", "client-endpoint")

# a peer whose last handshake is older than this is shown as idle
# (WireGuard re-handshakes every 2 minutes while traffic flows)
ONLINE_SECONDS = 180

# conditions that make a drop rule specific; a drop without any of them blocks everything
# that reaches it (e.g. defconf "drop all not coming from LAN")
_SPECIFIC = ("protocol", "dst-port", "src-port", "port", "src-address", "dst-address", "src-address-list",
             "dst-address-list", "connection-state", "connection-nat-state", "icmp-options", "packet-mark",
             "connection-mark", "routing-mark", "src-mac-address", "tcp-flags", "ipsec-policy", "layer7-protocol",
             "content", "dst-address-type", "src-address-type", "limit", "dst-limit", "nth", "random", "time")

_DUR_RE = re.compile(r"(\d+(?:\.\d+)?)(w|d|h|ms|m|s|us|ns)")
_UNIT = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 1e-3, "us": 1e-6, "ns": 1e-9}


def parse_duration(v: Any) -> Optional[int]:
    """RouterOS time ('1w2d3h4m5s', '2m14s', '1d03:04:05', '00:01:23', '83') → seconds, None if unknown."""
    if v is None:
        return None
    s = str(v).strip().lower()
    if not s or s in ("never", "none", "-"):
        return None
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return int(float(s))
    total = 0.0
    rest = s
    m = re.search(r"(\d+):(\d{1,2}):(\d{1,2})(?:\.\d+)?$", rest)
    if m:
        total += int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
        rest = rest[:m.start()]
    pos = 0
    for mm in _DUR_RE.finditer(rest):
        if mm.start() != pos:
            return None
        total += float(mm.group(1)) * _UNIT[mm.group(2)]
        pos = mm.end()
    if pos != len(rest):
        return None
    return int(total)


def _int(v: Any) -> Optional[int]:
    try:
        return int(float(str(v).strip()))
    except (TypeError, ValueError):
        return None


def _true(v: Any) -> bool:
    return str(v).strip().lower() in ("true", "yes")


def _port_in(spec: str, port: int) -> bool:
    for part in str(spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            if _int(a) is not None and _int(b) is not None and _int(a) <= port <= _int(b):
                return True
        elif _int(part) == port:
            return True
    return False


def firewall_status(rules: List[Dict[str, str]], port: Optional[int]) -> Dict[str, Any]:
    """Is UDP <port> accepted in the input chain, and is it reached before a blanket drop?"""
    out: Dict[str, Any] = {"accept": False, "blocked_by": None}
    if port is None:
        return out
    blocker = None
    for r in rules:
        if r.get("chain") != "input" or _true(r.get("disabled")):
            continue
        action = r.get("action", "")
        if action == "accept" and r.get("protocol") == "udp" and _port_in(r.get("dst-port", ""), port):
            out["accept"] = True
            out["blocked_by"] = blocker
            return out
        if blocker is None and action in ("drop", "reject") and not any(r.get(k) for k in _SPECIFIC):
            blocker = r.get("comment") or ("%s %s" % (action, r.get("in-interface-list") or
                                                       r.get("in-interface") or "all")).strip()
    out["blocked_by"] = blocker
    return out


def _peer(p: Dict[str, str]) -> Dict[str, Any]:
    d: Dict[str, Any] = {k: p[k] for k in PEER_FIELDS if p.get(k) not in (None, "")}
    psk = p.get("preshared-key")
    d["has_psk"] = None if is_masked(psk) else bool(psk and str(psk).lower() != "none")
    hs = parse_duration(p.get("last-handshake"))
    d["handshake_seconds"] = hs
    d["rx"] = _int(p.get("rx"))
    d["tx"] = _int(p.get("tx"))
    if _true(p.get("disabled")):
        d["status"] = "disabled"
    elif hs is None:
        d["status"] = "never"
    else:
        d["status"] = "online" if hs <= ONLINE_SECONDS else "idle"
    return d


def _networks(addresses: List[str]):
    nets = []
    for a in addresses:
        try:
            nets.append(ipaddress.ip_interface(a))
        except ValueError:
            continue
    return nets


def _suggest(addresses: List[str], peers: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Settings that let the generator add clients to this interface without collisions."""
    v4 = [n for n in _networks(addresses) if n.version == 4]
    if not v4:
        return None
    iface = v4[0]
    net = iface.network
    used = {iface.ip}
    for p in peers:
        for a in str(p.get("allowed-address", "")).split(","):
            try:
                n = ipaddress.ip_network(a.strip(), strict=False)
            except ValueError:
                continue
            if n.version != 4 or not n.subnet_of(net):
                continue
            if n.num_addresses <= 256:
                used.update(n)
            else:
                used.add(n.network_address)
    last = max(used)
    nxt = last + 1
    free = int(net.broadcast_address) - int(nxt)
    return {"cidr": str(net), "server_ip": str(iface.ip), "used": len(used) - 1,
            "next_free": str(nxt) if free > 0 else None, "free_after": max(free, 0)}


def _endpoint_hint(t: Transport) -> Dict[str, str]:
    try:
        c = t.get("ip/cloud")
    except Exception:
        return {}
    out = {}
    if _true(c.get("ddns-enabled")) and c.get("dns-name"):
        out["dns_name"] = c["dns-name"]
    if c.get("public-address"):
        out["public_address"] = c["public-address"]
    return out


def read_wireguard(t: Transport) -> Dict[str, Any]:
    ifaces = t.list("interface/wireguard")
    peers = [_peer(p) for p in t.list("interface/wireguard/peers")]
    addrs = t.list("ip/address")
    try:
        rules = t.list("ip/firewall/filter")
    except Exception:
        rules = []
    names = set()
    out_ifaces = []
    for i in ifaces:
        name = i.get("name", "")
        names.add(name)
        d: Dict[str, Any] = {k: i[k] for k in IFACE_FIELDS if i.get(k) not in (None, "")}
        d["addresses"] = [a.get("address") for a in addrs
                          if a.get("interface") == name and a.get("address") and not _true(a.get("disabled"))]
        mine = [p for p in peers if p.get("interface") == name]
        d["peers"] = mine
        d["firewall"] = firewall_status(rules, _int(i.get("listen-port")))
        d["suggest"] = _suggest(d["addresses"], mine)
        d["counts"] = {s: sum(1 for p in mine if p["status"] == s) for s in ("online", "idle", "never", "disabled")}
        out_ifaces.append(d)
    orphans = [p for p in peers if p.get("interface") not in names]
    return {"interfaces": out_ifaces, "orphan_peers": orphans, "endpoint": _endpoint_hint(t),
            "totals": {"interfaces": len(out_ifaces), "peers": len(peers),
                       "online": sum(1 for p in peers if p["status"] == "online")}}
