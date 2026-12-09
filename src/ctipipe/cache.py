"""Read-through store for index counters.

Contract
--------
``Cache(index, capacity=64)``
    Store in front of the index it is bound to.  Capacity is clamped to at
    least one, and the store never holds more than ``capacity`` entries:
    the oldest resident is evicted first.

``lookup(family, value, meter=None) -> {"n": int, "f": int} | None``
    Cached counters, or ``None`` when the entry is absent.  One ``query_ops``
    unit per call plus ``cache_hits`` / ``cache_misses``.

``store(family, value, stat, meter=None) -> None``
    Puts a copy of ``stat`` under ``(family, value)``.

``entries() -> [(family, value, n, f), ...]``
    Current residents in read order.
"""

from __future__ import annotations

import json

from .ingest import bump

DEFAULT_CAPACITY = 64
HEADER = b"CTC1"


class Cache:
    """Front store of per-key counters."""

    def __init__(self, index, capacity=DEFAULT_CAPACITY):
        self._index = index
        self._capacity = max(1, int(capacity))
        self._items = {}

    def lookup(self, family, value, meter=None):
        bump(meter, "query_ops")
        stat = self._items.get((family, value))
        if stat is None:
            bump(meter, "cache_misses")
            return None
        bump(meter, "cache_hits")
        return stat

    def store(self, family, value, stat, meter=None):
        key = (family, value)
        if key not in self._items:
            while len(self._items) >= self._capacity:
                self._items.pop(next(iter(self._items)))
        self._items[key] = {"n": int(stat["n"]), "f": int(stat["f"])}

    def peek(self, family, value):
        return self._items.get((family, value))

    def clear(self):
        self._items.clear()

    def entries(self):
        return [(family, value, stat["n"], stat["f"])
                for (family, value), stat in self._items.items()]

    def dump(self, meter=None):
        payload = [list(row) for row in self.entries()]
        return HEADER + json.dumps(payload, separators=(",", ":")).encode("utf-8")
