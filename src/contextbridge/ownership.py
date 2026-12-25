"""Which account a device, a grant or a call belongs to.

``admin`` is the site admin (there is exactly one, so it needs no id); a user is an account id
(``acct_…``, see :mod:`.oauth.accounts`). Device names are unique within an account only, so a name means
nothing without one: every lookup by name takes the account, and finds only that account's devices.

Stored grants name devices by their permanent registry id. :class:`Devices` turns those into names for
the account's own use, and back. An id whose device was removed, or belongs to someone else now, has no
name here, so a grant can never reach it, nor a new device that was given the old one's name.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

ADMIN = "admin"
LOCAL = "local"
"""The gateway's own computer. It has no registry record, and belongs to the admin."""


class Devices:
    """Names and ids of one registry's active devices, per account. ``registry`` may be None (only ``local``)."""

    def __init__(self, registry: Any | None) -> None:
        self._registry = registry

    def _mine(self, account: str) -> dict[str, str]:
        """{id: name} of the active devices ``account`` owns."""
        found = {LOCAL: LOCAL} if account == ADMIN else {}
        if self._registry is not None:
            self._registry.refresh()
            found.update({d.device_id: d.name for d in self._registry.devices() if d.active and d.owner == account})
        return found

    def names(self, ids: Iterable[str], account: str) -> dict[str, str]:
        """{id: name} for those of ``ids`` that ``account`` owns now; the others are left out."""
        mine = self._mine(account)
        return {i: mine[i] for i in ids if i in mine}

    def ids(self, names: Iterable[str], account: str) -> dict[str, str]:
        """{name: id} for those of ``names`` that are ``account``'s active devices; the others are left out."""
        mine = {name: device_id for device_id, name in self._mine(account).items()}
        return {n: mine[n] for n in names if n in mine}

    def label(self, device_id: str) -> str:
        """What to call a device in a record of the past, whoever owns it and whether or not it still exists."""
        record = self._registry.get(device_id) if self._registry is not None else None
        return record.name if record is not None else device_id
