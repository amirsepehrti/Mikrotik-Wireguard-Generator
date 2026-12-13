"""Transport interface + helpers common to REST and SSH.

A transport exposes a tiny CRUD surface over RouterOS menus, using the menu path in
slash form without a leading slash, e.g. ``interface/wireguard/peers``.
All property values are strings (that is how RouterOS REST returns them).
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

MENU_RE = re.compile(r"^[a-z0-9][a-z0-9-]*(/[a-z0-9][a-z0-9-]*)*$")
KEY_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*$")
ID_RE = re.compile(r"^\*[0-9A-Fa-f]+$")


def check_menu(menu: str) -> str:
    if not isinstance(menu, str) or not MENU_RE.match(menu):
        raise ValueError("invalid RouterOS menu path: %r" % (menu,))
    return menu


def check_id(item_id: str) -> str:
    if not isinstance(item_id, str) or not ID_RE.match(item_id):
        raise ValueError("invalid RouterOS item id: %r" % (item_id,))
    return item_id


def check_props(props: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for k, v in (props or {}).items():
        if not isinstance(k, str) or not KEY_RE.match(k):
            raise ValueError("invalid RouterOS property name: %r" % (k,))
        if isinstance(v, bool):
            v = "yes" if v else "no"
        v = str(v)
        if "\n" in v or "\r" in v or "\x00" in v:
            raise ValueError("property %s contains a control character" % k)
        out[k] = v
    return out


def norm_value(v: Any) -> str:
    """Normalise a RouterOS value for comparison (yes/true, no/false, whitespace)."""
    if isinstance(v, bool):
        return "true" if v else "false"
    s = str(v).strip()
    low = s.lower()
    if low in ("yes", "true"):
        return "true"
    if low in ("no", "false"):
        return "false"
    return s


class Transport:
    name = "base"

    def connect(self) -> Dict[str, str]:  # pragma: no cover - interface
        """Open the session and return {identity, version, board, ...}."""
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - interface
        pass

    def list(self, menu: str) -> List[Dict[str, str]]:  # pragma: no cover
        raise NotImplementedError

    def get(self, menu: str) -> Dict[str, str]:  # pragma: no cover
        """Read a single-object menu such as ``ip/dns``."""
        raise NotImplementedError

    def add(self, menu: str, props: Dict[str, str]) -> str:  # pragma: no cover
        """Create an item, return its ``.id``."""
        raise NotImplementedError

    def set(self, menu: str, item_id: Optional[str], props: Dict[str, str]) -> None:  # pragma: no cover
        """Change an item (``item_id``) or a single-object menu (``item_id=None``)."""
        raise NotImplementedError

    def remove(self, menu: str, item_id: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def run(self, command: str, props: Dict[str, str]) -> Any:  # pragma: no cover
        """Run a menu command, e.g. ``system/backup/save``."""
        raise NotImplementedError

    # context-manager sugar
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False
