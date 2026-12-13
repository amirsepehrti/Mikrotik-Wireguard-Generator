"""Desired state -> plan (diff against the live router) -> apply with rollback.

Spec (sent by the web UI or read from a JSON file):

    {"resources": [
        {"kind": "wg-interface",       "props": {"name": "wg0", "listen-port": "13231", "private-key": "…"}},
        {"kind": "wg-interface-check", "props": {"name": "wg0", "public-key": "…"}},
        {"kind": "ip-address",         "props": {"address": "10.10.10.1/24", "interface": "wg0", "comment": "WireGuard"}},
        {"kind": "firewall-filter",    "props": {"chain": "input", "action": "accept", "protocol": "udp", "dst-port": "13231", "comment": "…"}},
        {"kind": "firewall-nat",       "props": {"chain": "srcnat", "action": "masquerade", …}},
        {"kind": "dns",                "props": {"allow-remote-requests": "yes"}},
        {"kind": "wg-peer",            "props": {"interface": "wg0", "public-key": "…", "allowed-address": "10.10.10.2/32", "comment": "…"}}
    ]}

Rules: nothing is ever removed. Existing live interfaces are never modified (a different
listen-port / key would cut off existing clients) — that is reported as a conflict.
Peers are matched by public key and only updated when their own fields differ.
"""
from __future__ import annotations

import base64
import binascii
import time
from typing import Any, Callable, Dict, List, Optional

from .errors import ConflictError, RouterError, SpecError
from .transport import Transport, check_props, norm_value
from .x25519 import public_from_private

MENUS = {
    "wg-interface": "interface/wireguard",
    "wg-interface-check": "interface/wireguard",
    "ip-address": "ip/address",
    "firewall-filter": "ip/firewall/filter",
    "firewall-nat": "ip/firewall/nat",
    "dns": "ip/dns",
    "wg-peer": "interface/wireguard/peers",
}
SECRET_KEYS = ("private-key", "preshared-key")
# rule fields that narrow what a firewall rule matches
MATCHERS = ("chain", "action", "protocol", "src-address", "dst-address", "src-port", "dst-port",
            "in-interface", "out-interface", "in-interface-list", "out-interface-list",
            "src-address-list", "dst-address-list", "connection-state", "to-addresses", "to-ports")

Log = Callable[[str], None]


def _noop(_msg: str) -> None:
    pass


def redact(props: Dict[str, str]) -> Dict[str, str]:
    out = {}
    for k, v in props.items():
        out[k] = (v[:4] + "…") if (k in SECRET_KEYS and v) else v
    return out


def clamp_key(key: str) -> str:
    """Curve25519-clamp a base64 private key the way RouterOS stores it (others pass through)."""
    try:
        raw = bytearray(base64.b64decode(key, validate=True))
    except (binascii.Error, ValueError):
        return key
    if len(raw) != 32:
        return key
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    return base64.b64encode(bytes(raw)).decode("ascii")


def is_masked(v: Any) -> bool:
    """RouterOS shows secrets as ***** to users without the `sensitive` policy."""
    s = str(v or "")
    return bool(s) and set(s) == {"*"}


def _same(key: str, have: Any, want: Any) -> bool:
    if key == "private-key":
        return clamp_key(str(have)) == clamp_key(str(want))
    return norm_value(have) == norm_value(want)


def _is_true(v: Any) -> bool:
    return norm_value(v) == "true"


def _addr_set(v: str) -> set:
    return {x.strip() for x in str(v or "").split(",") if x.strip()}


def validate_spec(spec: Any) -> List[Dict[str, Any]]:
    if not isinstance(spec, dict) or not isinstance(spec.get("resources"), list):
        raise SpecError("spec must be an object with a 'resources' list")
    out = []
    for i, r in enumerate(spec["resources"]):
        if not isinstance(r, dict) or r.get("kind") not in MENUS:
            raise SpecError("resource #%d: unknown kind %r" % (i, (r or {}).get("kind") if isinstance(r, dict) else r))
        try:
            props = check_props(r.get("props") or {})
        except ValueError as e:
            raise SpecError("resource #%d: %s" % (i, e))
        kind = r["kind"]
        need = {
            "wg-interface": ("name", "listen-port", "private-key"),
            "wg-interface-check": ("name",),
            "ip-address": ("address", "interface"),
            "firewall-filter": ("chain", "action"),
            "firewall-nat": ("chain", "action"),
            "dns": (),
            "wg-peer": ("interface", "public-key", "allowed-address"),
        }[kind]
        missing = [k for k in need if not props.get(k)]
        if missing:
            raise SpecError("resource #%d (%s): missing %s" % (i, kind, ", ".join(missing)))
        out.append({"kind": kind, "props": props, "label": str(r.get("label") or "")})
    # duplicate peer keys / addresses inside the spec itself
    seen_keys, seen_addr = {}, {}
    for r in out:
        if r["kind"] != "wg-peer":
            continue
        p = r["props"]
        if p["public-key"] in seen_keys:
            raise SpecError("duplicate peer public key in spec (%s)" % p.get("comment", ""))
        seen_keys[p["public-key"]] = True
        for a in _addr_set(p["allowed-address"]):
            if a in seen_addr:
                raise SpecError("allowed-address %s used by two peers in the spec" % a)
            seen_addr[a] = True
    return out


class Planner:
    def __init__(self, transport: Transport, place_before_drop: bool = True):
        self.t = transport
        self.place_before_drop = place_before_drop
        self._cache: Dict[str, Any] = {}

    def _list(self, menu: str) -> List[Dict[str, str]]:
        if menu not in self._cache:
            self._cache[menu] = self.t.list(menu)
        return self._cache[menu]

    def _get(self, menu: str) -> Dict[str, str]:
        if menu not in self._cache:
            self._cache[menu] = self.t.get(menu)
        return self._cache[menu]

    # ---------- per-kind planning ----------
    def _item(self, kind, label, action, reason="", item_id=None, props=None, changes=None, before=None):
        return {"kind": kind, "menu": MENUS[kind], "label": label, "action": action, "reason": reason,
                "id": item_id, "props": props or {}, "changes": changes or {}, "before": before or {}}

    def _plan_interface(self, props, label):
        cur = next((x for x in self._list("interface/wireguard") if x.get("name") == props["name"]), None)
        if cur is None:
            return self._item("wg-interface", label, "create", "new WireGuard interface", props=props)
        diffs = {}
        for k, v in props.items():
            if k == "private-key":
                # compare through the public key: immune to masking (*****) and clamping
                want_pub, have_pub = public_from_private(v), cur.get("public-key")
                if want_pub and have_pub:
                    if want_pub != have_pub:
                        diffs[k] = [have_pub, want_pub]
                    continue
                if not cur.get(k) or is_masked(cur.get(k)):
                    continue  # unknown → cannot compare
            if k in cur and not _same(k, cur.get(k), v):
                diffs[k] = [cur.get(k), v]
        if diffs:
            shown = {k: ("(differs)" if k in SECRET_KEYS else "%s → %s" % (a, b)) for k, (a, b) in diffs.items()}
            return self._item("wg-interface", label, "conflict",
                              "interface %s already exists with different %s — not touching a live interface "
                              "(use another interface name, or the 'existing server' mode)" %
                              (props["name"], ", ".join("%s %s" % (k, s) for k, s in shown.items())),
                              item_id=cur.get(".id"), props=props)
        return self._item("wg-interface", label, "skip", "already exists with the same settings",
                          item_id=cur.get(".id"), props=props)

    def _plan_interface_check(self, props, label):
        cur = next((x for x in self._list("interface/wireguard") if x.get("name") == props["name"]), None)
        if cur is None:
            return self._item("wg-interface-check", label, "conflict",
                              "WireGuard interface %s does not exist on the router" % props["name"], props=props)
        want_pub = props.get("public-key")
        if want_pub and cur.get("public-key") and cur.get("public-key") != want_pub:
            return self._item("wg-interface-check", label, "conflict",
                              "interface %s has public key %s…, not the one in the settings — clients would not connect"
                              % (props["name"], cur.get("public-key", "")[:8]), item_id=cur.get(".id"), props=props)
        return self._item("wg-interface-check", label, "skip", "interface exists (public key matches)"
                          if want_pub and cur.get("public-key") else "interface exists",
                          item_id=cur.get(".id"), props=props)

    def _plan_address(self, props, label):
        for cur in self._list("ip/address"):
            if cur.get("address") == props["address"]:
                if cur.get("interface") == props["interface"]:
                    return self._item("ip-address", label, "skip", "address already present",
                                      item_id=cur.get(".id"), props=props)
                return self._item("ip-address", label, "conflict",
                                  "%s is already set on interface %s" % (props["address"], cur.get("interface")),
                                  item_id=cur.get(".id"), props=props)
        return self._item("ip-address", label, "create", "new address", props=props)

    def _plan_rule(self, kind, props, label):
        menu = MENUS[kind]
        rules = self._list(menu)
        ours = {k: v for k, v in props.items() if k != "comment"}
        for cur in rules:
            if _is_true(cur.get("dynamic")):
                continue
            if any(norm_value(cur.get(k, "")) != norm_value(v) for k, v in ours.items()):
                continue
            if any(cur.get(m) for m in MATCHERS if m not in ours):
                continue  # the existing rule is narrower than ours
            if _is_true(cur.get("disabled")):
                return self._item(kind, label, "skip", "an identical rule exists but is DISABLED — enable it manually",
                                  item_id=cur.get(".id"), props=props)
            return self._item(kind, label, "skip", "identical rule already present", item_id=cur.get(".id"), props=props)
        props = dict(props)
        reason = "new rule (appended)"
        if kind == "firewall-filter" and self.place_before_drop and norm_value(props.get("action")) == "accept":
            for cur in rules:
                if (cur.get("chain") == props["chain"] and cur.get("action") in ("drop", "reject")
                        and not _is_true(cur.get("disabled")) and not _is_true(cur.get("dynamic"))):
                    props["place-before"] = cur[".id"]
                    reason = "new rule, placed before the first %s rule in chain %s (%s)" % (
                        cur.get("action"), props["chain"], cur.get("comment") or cur[".id"])
                    break
        return self._item(kind, label, "create", reason, props=props)

    def _plan_dns(self, props, label):
        cur = self._get("ip/dns")
        changes = {k: [cur.get(k), v] for k, v in props.items() if norm_value(cur.get(k, "")) != norm_value(v)}
        if not changes:
            return self._item("dns", label, "skip", "DNS already configured", props=props)
        before = {k: ("yes" if _is_true(cur.get(k)) else "no") if norm_value(cur.get(k, "")) in ("true", "false")
                  else cur.get(k, "") for k in changes}
        return self._item("dns", label, "update", "change " + ", ".join(changes), props=props,
                          changes=changes, before=before)

    def _plan_peer(self, props, label):
        peers = self._list("interface/wireguard/peers")
        want_addr = _addr_set(props["allowed-address"])
        cur = next((p for p in peers if p.get("public-key") == props["public-key"]), None)
        for p in peers:
            if p is cur or p.get("interface") != props["interface"]:
                continue
            clash = want_addr & _addr_set(p.get("allowed-address"))
            if clash:
                return self._item("wg-peer", label, "conflict",
                                  "%s is already used by peer %s" % (", ".join(sorted(clash)),
                                                                     p.get("comment") or p.get("name") or p.get(".id")),
                                  item_id=p.get(".id"), props=props)
        if cur is None:
            return self._item("wg-peer", label, "create", "new peer", props=props)
        if cur.get("interface") != props["interface"]:
            return self._item("wg-peer", label, "conflict",
                              "this public key already exists on interface %s" % cur.get("interface"),
                              item_id=cur.get(".id"), props=props)
        changes, before = {}, {}
        for k, v in props.items():
            if k in ("public-key", "interface"):
                continue
            have = cur.get(k)
            if have is None or (k in SECRET_KEYS and is_masked(have)):
                continue  # not returned / masked (no `sensitive` policy) → cannot compare
            same = (_addr_set(have) == _addr_set(v)) if k == "allowed-address" else (norm_value(have) == norm_value(v))
            if not same:
                changes[k] = ["(secret)" if k in SECRET_KEYS else have, "(secret)" if k in SECRET_KEYS else v]
                before[k] = have
        if not changes:
            return self._item("wg-peer", label, "skip", "peer already present", item_id=cur.get(".id"), props=props)
        return self._item("wg-peer", label, "update", "change " + ", ".join(changes),
                          item_id=cur.get(".id"), props={k: props[k] for k in changes}, changes=changes, before=before)

    # ---------- public ----------
    def plan(self, spec: Any) -> Dict[str, Any]:
        resources = validate_spec(spec)
        items = []
        for r in resources:
            kind, props = r["kind"], r["props"]
            label = r["label"] or self._default_label(kind, props)
            if kind == "wg-interface":
                it = self._plan_interface(props, label)
            elif kind == "wg-interface-check":
                it = self._plan_interface_check(props, label)
            elif kind == "ip-address":
                it = self._plan_address(props, label)
            elif kind in ("firewall-filter", "firewall-nat"):
                it = self._plan_rule(kind, props, label)
            elif kind == "dns":
                it = self._plan_dns(props, label)
            else:
                it = self._plan_peer(props, label)
            items.append(it)
        summary = {a: sum(1 for i in items if i["action"] == a) for a in ("create", "update", "skip", "conflict")}
        return {"items": items, "summary": summary, "warnings": self._warnings(resources)}

    def _warnings(self, resources) -> List[str]:
        w = []
        for r in resources:
            if r["kind"] == "firewall-nat" and r["props"].get("out-interface"):
                names = {x.get("name") for x in self._list("interface")}
                oi = r["props"]["out-interface"]
                if names and oi not in names:
                    w.append("NAT out-interface '%s' does not exist on the router — check the WAN interface" % oi)
        return w

    @staticmethod
    def _default_label(kind, props):
        if kind == "wg-peer":
            return "peer %s (%s)" % (props.get("comment") or "", props.get("allowed-address"))
        if kind in ("wg-interface", "wg-interface-check"):
            return "interface %s" % props.get("name")
        if kind == "ip-address":
            return "address %s" % props.get("address")
        if kind == "dns":
            return "ip dns"
        return "%s %s %s" % (kind, props.get("chain"), props.get("comment") or "")


def public_plan(plan: Dict[str, Any]) -> Dict[str, Any]:
    """Plan copy safe to send to the browser / logs (secrets shortened)."""
    items = []
    for it in plan["items"]:
        c = dict(it)
        c["props"] = redact(it["props"])
        c.pop("before", None)
        items.append(c)
    return {"items": items, "summary": plan["summary"], "warnings": plan["warnings"]}


def apply(transport: Transport, spec: Any, backup: bool = True, rollback_on_error: bool = True,
          place_before_drop: bool = True, log: Log = _noop) -> Dict[str, Any]:
    """Re-plan against the live router, then apply. Raises ConflictError if anything conflicts."""
    plan = Planner(transport, place_before_drop=place_before_drop).plan(spec)
    result: Dict[str, Any] = {"plan": public_plan(plan), "applied": [], "backup": None,
                              "rolled_back": False, "ok": False}
    conflicts = [i for i in plan["items"] if i["action"] == "conflict"]
    if conflicts:
        raise ConflictError("%d conflict(s) — nothing was changed: %s" %
                            (len(conflicts), "; ".join("%s: %s" % (c["label"], c["reason"]) for c in conflicts)))
    todo = [i for i in plan["items"] if i["action"] in ("create", "update")]
    if not todo:
        log("nothing to do — the router already matches")
        result["ok"] = True
        return result

    if backup:
        name = time.strftime("wg-agent-%Y%m%d-%H%M%S")
        log("backup: /system backup save name=%s" % name)
        try:
            transport.run("system/backup/save", {"name": name})
        except RouterError as e:
            raise RouterError("backup failed, nothing was changed: %s — the router user needs the 'test' and "
                              "'policy' policies for /system backup save (RouterOS 7.24), or untick the backup "
                              "option" % e)
        result["backup"] = name + ".backup"
        try:
            transport.run("export", {"file": name})
            result["backup"] += " + %s.rsc" % name
        except Exception as e:  # export is a convenience; the binary backup is what matters
            log("  (export to %s.rsc skipped: %s — export to a file needs the 'ftp' policy)" % (name, e))

    journal: List[Dict[str, Any]] = []
    try:
        for it in todo:
            if it["action"] == "create":
                new_id = transport.add(it["menu"], it["props"])
                journal.append({"op": "remove", "menu": it["menu"], "id": new_id, "label": it["label"]})
                log("✓ created %s (%s)" % (it["label"], new_id))
                result["applied"].append({"label": it["label"], "action": "create", "id": new_id})
            else:
                target = it["id"] if it["kind"] != "dns" else None
                transport.set(it["menu"], target, it["props"])
                journal.append({"op": "set", "menu": it["menu"], "id": target, "props": it["before"],
                                "label": it["label"]})
                log("✓ updated %s" % it["label"])
                result["applied"].append({"label": it["label"], "action": "update", "id": target})
    except Exception as e:
        log("✗ %s" % e)
        result["error"] = str(e)
        if rollback_on_error and journal:
            log("rolling back %d change(s)…" % len(journal))
            for j in reversed(journal):
                try:
                    if j["op"] == "remove":
                        transport.remove(j["menu"], j["id"])
                    else:
                        transport.set(j["menu"], j["id"], j["props"])
                    log("  ↺ undone %s" % j["label"])
                except Exception as e2:  # keep going, report what could not be undone
                    log("  ✗ could not undo %s: %s" % (j["label"], e2))
            result["rolled_back"] = True
        return result
    result["ok"] = True
    log("done: %d change(s) applied" % len(todo))
    return result
