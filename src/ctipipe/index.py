"""Threat intel feed inventory index: per-key sighting and positive-verdict counters.

Contract
--------
``FAMILIES``
    Ordered tuple of attribute families: ``(("indicator", "feed", "tlp", "kind", "band"))``.

``band_of(confidence) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.  ``band``
    is derived from ``confidence``, every other family reads its own field.

``Index.add(record, meter=None) -> None``
    Fold one canonical record into the counters.  Rows that fail
    normalisation leave the counters untouched.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and positive counts for that key.

``Index.totals() -> {"n": int, "f": int}`` and ``Index.prior() -> float``
    Global counters and the smoothed global positive rate.

``Index.entries()``, ``Index.keys()``, ``Index.dump()`` / ``Index.load()``
    Footprint and serialisation of the counters.  ``dump`` emits a
    canonical, fixed-width binary layout: bytes depend only on the counter
    values, never on arrival order, and ``load(dump())`` restores every
    counter exactly.
"""

from __future__ import annotations

import struct

from .ingest import Rejected, bump, normalize_record

FAMILIES = ("indicator", "feed", "tlp", "kind", "band")
FIELD = {"indicator": "indicator", "feed": "feed", "tlp": "tlp", "kind": "kind"}
CONF_BANDS = (40, 70, 90)
HEADER = b"CTX1"


def band_of(confidence):
    """Bucket a score into one of ``g0``..``g3``."""
    for position, edge in enumerate(CONF_BANDS):
        if confidence < edge:
            return "g" + str(position)
    return "g3"


def key_of(family, record):
    """Value of ``family`` for a canonical record."""
    if family == "band":
        return band_of(record["confidence"])
    return record[FIELD[family]]


class Index:
    """Counters keyed by ``(family, value)`` plus global totals.

    The canonical records are also kept in memory so the scoring model can
    be fitted; they never enter the serialised form.
    """

    def __init__(self):
        self._stats = {}
        self._total = [0, 0]
        self.records = []
        self._bit_model = None

    def add(self, record, meter=None):
        try:
            row = normalize_record(record)
        except Rejected:
            return
        label = row["malicious"]
        bump(meter, "index_ops", len(FAMILIES))
        self._total[0] += 1
        self._total[1] += label
        self.records.append(row)
        self._bit_model = None
        for family in FAMILIES:
            value = key_of(family, row)
            cell = self._stats.get((family, value))
            if cell is None:
                cell = [0, 0]
                self._stats[(family, value)] = cell
            cell[0] += 1
            cell[1] += label

    def examine(self, family, value, meter=None):
        bump(meter, "index_probes")
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def totals(self):
        return {"n": int(self._total[0]), "f": int(self._total[1])}

    def prior(self):
        n, f = self._total
        if n == 0:
            return 0.15
        return (f + 1.0) / (n + 2.0)

    def entries(self):
        return len(self._stats)

    def keys(self):
        return list(self._stats)

    def dump(self, meter=None):
        """Serialise the counters in a canonical, order-independent layout."""
        families = {}
        for (family, value), cell in self._stats.items():
            families.setdefault(family, {})[value] = cell
        parts = [HEADER, struct.pack("<II", self._total[0], self._total[1])]
        parts.append(struct.pack("<H", len(families)))
        for family in sorted(families):
            name = family.encode("utf-8")
            parts.append(struct.pack("<H", len(name)))
            parts.append(name)
            cells = families[family]
            parts.append(struct.pack("<H", len(cells)))
            for value in sorted(cells):
                data = value.encode("utf-8")
                n, f = cells[value]
                parts.append(struct.pack("<H", len(data)))
                parts.append(data)
                parts.append(struct.pack("<II", int(n), int(f)))
        return b"".join(parts)

    @classmethod
    def load(cls, data):
        """Restore an index from :meth:`dump` bytes, counter for counter."""
        if not data.startswith(HEADER):
            raise ValueError("bad index header")
        view = memoryview(data)
        pos = len(HEADER)

        def take(fmt):
            nonlocal pos
            values = struct.unpack_from(fmt, view, pos)
            pos += struct.calcsize(fmt)
            return values

        instance = cls()
        total_n, total_f = take("<II")
        instance._total = [int(total_n), int(total_f)]
        (family_count,) = take("<H")
        for _ in range(family_count):
            (name_len,) = take("<H")
            family = bytes(view[pos:pos + name_len]).decode("utf-8")
            pos += name_len
            (cell_count,) = take("<H")
            for _ in range(cell_count):
                (value_len,) = take("<H")
                value = bytes(view[pos:pos + value_len]).decode("utf-8")
                pos += value_len
                n, f = take("<II")
                instance._stats[(family, value)] = [int(n), int(f)]
        return instance
