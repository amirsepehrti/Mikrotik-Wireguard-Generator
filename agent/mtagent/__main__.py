"""Command line entry point.

    python3 -m mtagent serve                      # web UI + API on http://127.0.0.1:8765
    python3 -m mtagent test  --host 192.168.88.1 --user wgagent
    python3 -m mtagent plan  --spec mikrotik-agent-spec.json
    python3 -m mtagent apply --spec mikrotik-agent-spec.json --yes
    python3 -m mtagent wireguard --host 192.168.88.1 --user wgagent   # read-only status [--json]
    python3 -m mtagent fingerprint --host 192.168.88.1

The password is read from $MT_PASSWORD, or prompted for (never pass it on the command line).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import webbrowser

from . import __version__
from .errors import AgentError
from .planner import Planner, apply, public_plan
from .server import AgentServer, default_web_root, guess_wan, make_transport
from .transport_rest import probe_fingerprint
from .wgstate import read_wireguard

ICON = {"create": "+", "update": "~", "skip": "=", "conflict": "!"}


def _router_args(p):
    p.add_argument("--spec", help="JSON spec downloaded from the web UI (may include router + options)")
    p.add_argument("--transport", choices=["rest", "ssh"])
    p.add_argument("--host", help="router address")
    p.add_argument("--port", type=int)
    p.add_argument("--scheme", choices=["https", "http"])
    p.add_argument("--user")
    p.add_argument("--fingerprint", help="pin the router's TLS (sha256 hex) or SSH (SHA256:…) fingerprint")
    p.add_argument("--key", dest="key_path", help="SSH private key file (ssh transport)")
    p.add_argument("--verify-tls", action="store_true", help="verify the HTTPS certificate against system CAs")


def _load(args):
    doc = {}
    if getattr(args, "spec", None):
        with open(args.spec, "r", encoding="utf-8") as f:
            doc = json.load(f)
    router = dict(doc.get("router") or {})
    for k in ("transport", "host", "port", "scheme", "user", "fingerprint", "key_path"):
        v = getattr(args, k, None)
        if v:
            router[k] = v
    if getattr(args, "verify_tls", False):
        router["verify_tls"] = True
    router.setdefault("transport", "rest")
    router.setdefault("user", "admin")
    if not router.get("host"):
        sys.exit("error: router host missing (--host or router.host in the spec)")
    pw = os.environ.get("MT_PASSWORD")
    if pw is None and not router.get("key_path"):
        pw = getpass.getpass("Password for %s@%s: " % (router["user"], router["host"]))
    router["password"] = pw or ""
    return router, doc.get("spec") or ({"resources": doc["resources"]} if "resources" in doc else None), \
        doc.get("options") or {}


def _print_plan(plan):
    for it in plan["items"]:
        print(" %s %-9s %-40s %s" % (ICON.get(it["action"], "?"), it["action"], it["label"][:40], it["reason"]))
    for w in plan.get("warnings", []):
        print(" ⚠ " + w)
    s = plan["summary"]
    print("\n %d to create, %d to update, %d unchanged, %d conflict(s)" %
          (s["create"], s["update"], s["skip"], s["conflict"]))


def cmd_serve(args):
    root = os.path.realpath(args.web_root or default_web_root())
    if not os.path.isfile(os.path.join(root, "index.html")):
        sys.exit("error: index.html not found in %s (use --web-root)" % root)
    if bool(args.tls_cert) != bool(args.tls_key):
        sys.exit("error: --tls-cert and --tls-key go together")
    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.tls_cert:
        print("WARNING: listening on %s without TLS — if this port is reachable from the network, router "
              "passwords cross it in plain HTTP. Publish it on 127.0.0.1 (SSH tunnel) or use "
              "--tls-cert/--tls-key." % args.host, file=sys.stderr)
    hosts = list(args.allow_host or ())
    for h in os.environ.get("MTAGENT_ALLOW_HOSTS", "").split(","):
        if h.strip():
            hosts.append(h.strip())
    srv = AgentServer(args.host, args.port, root, quiet=args.quiet, extra_hosts=hosts,
                      tls_cert=args.tls_cert or "", tls_key=args.tls_key or "")
    url = "%s://%s:%d/" % (srv.scheme, "127.0.0.1" if args.host in ("0.0.0.0", "::", "127.0.0.1") else args.host,
                           srv.server_address[1])
    print("mtagent %s — open %s  (Ctrl+C to stop)" % (__version__, url))
    if args.open:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")
    finally:
        srv.server_close()


def cmd_test(args):
    router, _, _ = _load(args)
    with make_transport(router) as t:
        info = t.connect()
        print(json.dumps({"router": info, "wan_guess": guess_wan(t),
                          "wireguard_interfaces": [x.get("name") for x in t.list("interface/wireguard")]},
                         indent=2, ensure_ascii=False))


def cmd_plan(args):
    router, spec, opts = _load(args)
    if spec is None:
        sys.exit("error: --spec with resources is required")
    with make_transport(router) as t:
        info = t.connect()
        print("router: %s — RouterOS %s (%s)\n" % (info.get("identity"), info.get("version"), info.get("board")))
        plan = public_plan(Planner(t, place_before_drop=opts.get("place_before_drop", True) is not False).plan(spec))
    _print_plan(plan)
    return 1 if plan["summary"]["conflict"] else 0


def cmd_apply(args):
    router, spec, opts = _load(args)
    if spec is None:
        sys.exit("error: --spec with resources is required")
    with make_transport(router) as t:
        info = t.connect()
        print("router: %s — RouterOS %s (%s)\n" % (info.get("identity"), info.get("version"), info.get("board")))
        planner = Planner(t, place_before_drop=opts.get("place_before_drop", True) is not False)
        plan = public_plan(planner.plan(spec))
        _print_plan(plan)
        if plan["summary"]["conflict"]:
            print("\nconflicts found — nothing changed.")
            return 1
        if not (plan["summary"]["create"] or plan["summary"]["update"]):
            print("\nnothing to do.")
            return 0
        if not args.yes:
            if input("\nApply these changes to %s? [y/N] " % router["host"]).strip().lower() not in ("y", "yes"):
                print("aborted.")
                return 1
        res = apply(t, spec, backup=not args.no_backup and opts.get("backup", True) is not False,
                    rollback_on_error=not args.no_rollback and opts.get("rollback_on_error", True) is not False,
                    place_before_drop=opts.get("place_before_drop", True) is not False, log=print)
    if res.get("backup"):
        print("backup on router: %s" % res["backup"])
    return 0 if res["ok"] else 2


def human_bytes(n):
    if n is None:
        return "-"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0


def human_age(sec):
    if sec is None:
        return "never"
    if sec < 60:
        return "%ds ago" % sec
    if sec < 3600:
        return "%dm %ds ago" % divmod(sec, 60)
    if sec < 86400:
        h, r = divmod(sec, 3600)
        return "%dh %dm ago" % (h, r // 60)
    d, r = divmod(sec, 86400)
    return "%dd %dh ago" % (d, r // 3600)


def cmd_wireguard(args):
    router, _, _ = _load(args)
    with make_transport(router) as t:
        info = t.connect()
        state = read_wireguard(t)
    if args.json:
        print(json.dumps({"router": info, "wireguard": state}, indent=2, ensure_ascii=False))
        return 0
    print("router: %s — RouterOS %s (%s)" % (info.get("identity"), info.get("version"), info.get("board")))
    if not state["interfaces"]:
        print("\nno WireGuard interface on this router.")
    dot = {"online": "●", "idle": "○", "never": "·", "disabled": "×"}
    for i in state["interfaces"]:
        fw = i["firewall"]
        fw_txt = ("input accept OK" if fw["accept"] and not fw["blocked_by"] else
                  "accept rule is below '%s'" % fw["blocked_by"] if fw["accept"] else "no input accept rule")
        print("\n%s  port %s  mtu %s  %s%s" % (i.get("name"), i.get("listen-port", "-"), i.get("mtu", "-"),
                                             ", ".join(i["addresses"]) or "no address",
                                             "  [disabled]" if i.get("disabled") == "true" else ""))
        print("  public key: %s" % i.get("public-key", "-"))
        print("  firewall:   UDP %s — %s" % (i.get("listen-port", "-"), fw_txt))
        c = i["counts"]
        print("  peers:      %d (%d online, %d idle, %d never, %d disabled)" %
              (len(i["peers"]), c["online"], c["idle"], c["never"], c["disabled"]))
        for p in i["peers"]:
            ep = p.get("current-endpoint-address") or p.get("endpoint-address") or ""
            if ep and (p.get("current-endpoint-port") or p.get("endpoint-port")):
                ep += ":" + (p.get("current-endpoint-port") or p.get("endpoint-port"))
            print("   %s %-18s %-20s %-14s rx %-10s tx %-10s %s" % (
                dot.get(p["status"], "?"), (p.get("comment") or p.get("name") or "")[:18],
                p.get("allowed-address", "")[:20], human_age(p["handshake_seconds"])[:14],
                human_bytes(p["rx"]), human_bytes(p["tx"]), ep))
    for p in state["orphan_peers"]:
        print("\n! peer %s points to missing interface %s" % (p.get("public-key", "")[:12], p.get("interface")))
    return 0


def cmd_fingerprint(args):
    print(probe_fingerprint(args.host, args.port or 443))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mtagent", description="Apply WireGuard settings directly to MikroTik.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd")

    env = os.environ.get
    p = sub.add_parser("serve", help="run the web UI + local API (default)")
    p.add_argument("--host", default=env("MTAGENT_HOST", "127.0.0.1"), help="listen address ($MTAGENT_HOST)")
    p.add_argument("--port", type=int, default=int(env("MTAGENT_PORT", "8765")), help="($MTAGENT_PORT)")
    p.add_argument("--web-root", default=env("MTAGENT_WEB_ROOT"),
                   help="folder that contains index.html (default: repo root, $MTAGENT_WEB_ROOT)")
    p.add_argument("--allow-host", action="append",
                   help="extra host name the browser may use, e.g. the LXC's IP or DNS name "
                        "(repeatable; also $MTAGENT_ALLOW_HOSTS, comma separated)")
    p.add_argument("--tls-cert", default=env("MTAGENT_TLS_CERT"), help="PEM certificate → serve HTTPS ($MTAGENT_TLS_CERT)")
    p.add_argument("--tls-key", default=env("MTAGENT_TLS_KEY"), help="PEM private key ($MTAGENT_TLS_KEY)")
    p.add_argument("--open", action="store_true", help="open the browser")
    p.add_argument("--quiet", action="store_true")
    p.set_defaults(fn=cmd_serve)

    for name, fn, hlp in (("test", cmd_test, "check connection / credentials"),
                          ("plan", cmd_plan, "show what would change (dry run)"),
                          ("apply", cmd_apply, "apply the spec to the router"),
                          ("wireguard", cmd_wireguard, "show the router's current WireGuard setup (read-only)")):
        p = sub.add_parser(name, help=hlp)
        _router_args(p)
        if name == "apply":
            p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
            p.add_argument("--no-backup", action="store_true")
            p.add_argument("--no-rollback", action="store_true")
        if name == "wireguard":
            p.add_argument("--json", action="store_true", help="machine-readable output")
        p.set_defaults(fn=fn)

    p = sub.add_parser("fingerprint", help="print the router's HTTPS certificate fingerprint for pinning")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int)
    p.set_defaults(fn=cmd_fingerprint)

    args = ap.parse_args(argv)
    if not args.cmd:
        args = ap.parse_args(["serve"] + list(argv or sys.argv[1:]))
    try:
        rc = args.fn(args)
    except AgentError as e:
        print("error: %s" % e, file=sys.stderr)
        rc = 2
    return rc or 0


if __name__ == "__main__":
    sys.exit(main())
