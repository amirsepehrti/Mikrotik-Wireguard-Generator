"""mtagent — local agent that applies WireGuard settings directly to a MikroTik router.

Transports:
  * rest — RouterOS v7 REST API over HTTPS (www-ssl) or HTTP (www). Stdlib only.
  * ssh  — RouterOS CLI over SSH (needs the optional `paramiko` package, RouterOS >= 7.13).

WireGuard only exists on RouterOS v7, so the legacy binary API (8728/8729) is not needed.
"""

__version__ = "1.1.0"
