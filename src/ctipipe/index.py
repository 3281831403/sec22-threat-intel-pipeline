"""Threat intel feed inventory index: per-key sighting and positive-verdict counters.

Contract
--------
``FAMILIES``
    Ordered tuple of attribute families: ``(("indicator", "feed", "tlp", "kind", "band"))``.

``band_of(confidence) -> str`` and ``key_of(family, record) -> str``
    Map a canonical observation to the value used for one family.  ``band``
    is derived from ``confidence``, every other family reads its own field.

``Index.add(record, meter=None) -> None``
    Fold one canonical record into the counters.  Charged one ``index_ops``
    unit per family.

``Index.examine(family, value, meter=None) -> {"n": int, "f": int}``
    Sighting and positive counts for that key, ``{"n": 0, "f": 0}`` when the
    key was never seen.  Always a fresh mapping, never internal storage.

``Index.prior() -> float``
    Observed positive rate over every record folded in, clamped to
    ``[0.02, 0.6]``; ``0.15`` while the index is empty.

``Index.entries() -> int`` and ``Index.keys() -> [(family, value), ...]``
    Current footprint of the counters, keys in sorted order.

``Index.dump() -> bytes`` / ``Index.load(data) -> Index``
    Deterministic compact encoding of the counters, independent of the order
    in which records were added, and small enough to ship with the model.
"""

from __future__ import annotations

import struct

from .ingest import bump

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


def _put_varint(out, number):
    while True:
        chunk = number & 0x7F
        number >>= 7
        if number:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            return


def _get_varint(data, position):
    value = 0
    shift = 0
    while True:
        chunk = data[position]
        position += 1
        value |= (chunk & 0x7F) << shift
        if not chunk & 0x80:
            return value, position
        shift += 7


class Index:
    """Counters keyed by ``(family, value)``.

    ``version`` advances with every accepted record so a cache bound to this
    index can tell whether its residents are still current.
    """

    def __init__(self):
        self._stats = {}
        self.version = 0
        self.total = [0, 0]

    # -- build ---------------------------------------------------------
    def add(self, record, meter=None):
        label = int(record["malicious"])
        for family in FAMILIES:
            bump(meter, "index_ops")
            key = (family, key_of(family, record))
            cell = self._stats.get(key)
            if cell is None:
                cell = [0, 0]
                self._stats[key] = cell
            cell[0] += 1
            cell[1] += label
        self.total[0] += 1
        self.total[1] += label
        self.version += 1

    # -- read ----------------------------------------------------------
    def examine(self, family, value, meter=None):
        cell = self._stats.get((family, value))
        if cell is None:
            return {"n": 0, "f": 0}
        return {"n": int(cell[0]), "f": int(cell[1])}

    def prior(self):
        if self.total[0] <= 0:
            return 0.15
        rate = self.total[1] / self.total[0]
        return max(0.02, min(0.6, rate))

    def entries(self):
        return len(self._stats)

    def keys(self):
        return sorted(self._stats)

    # -- serialise -----------------------------------------------------
    def dump(self, meter=None):
        out = bytearray(HEADER)
        _put_varint(out, len(self._stats))
        for family, value in sorted(self._stats):
            raw = value.encode("utf-8")
            out.append(FAMILIES.index(family))
            _put_varint(out, len(raw))
            out.extend(raw)
            cell = self._stats[(family, value)]
            _put_varint(out, cell[0])
            _put_varint(out, cell[1])
        out.extend(struct.pack(">QI", int(self.total[0]), int(self.total[1])))
        return bytes(out)

    @classmethod
    def load(cls, data):
        if not data.startswith(HEADER):
            raise ValueError("bad index header")
        position = len(HEADER)
        count, position = _get_varint(data, position)
        instance = cls()
        for _ in range(count):
            code = data[position]
            position += 1
            length, position = _get_varint(data, position)
            value = data[position:position + length].decode("utf-8")
            position += length
            n, position = _get_varint(data, position)
            f, position = _get_varint(data, position)
            instance._stats[(FAMILIES[code], value)] = [n, f]
        total_n, total_f = struct.unpack(">QI", data[position:position + 12])
        instance.total = [int(total_n), int(total_f)]
        return instance
