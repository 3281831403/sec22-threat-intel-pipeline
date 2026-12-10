"""Intake: turn raw cyber threat intel rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: iid, seen, indicator, feed, tlp, kind, confidence, malicious.  ``CODES1``,
    ``CODES2`` and ``CODES3`` are the accepted code sets.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with exactly the keys in :data:`SCHEMA`, every
    value in canonical form.  Strings are stripped, ``indicator``/``feed``/
    ``kind`` are lower-cased and ``tlp`` is upper-cased.  Code fields must
    belong to their code set, ``seen`` must lie in ``(0, MAX_TIME]``,
    ``confidence`` in ``[0, MAX_NUM]`` and ``malicious`` must be ``0``/``1``.
    Anything else raises :class:`Rejected`.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once.  A row whose ``iid`` already appeared earlier
    in the same batch is refused as ``duplicate:iid``.

The meter is charged one ``ingest_ops`` unit per canonical field that has to
be read, plus one unit per row for the duplicate check.
"""

from __future__ import annotations

SCHEMA = ("iid", "seen", "indicator", "feed", "tlp", "kind", "confidence", "malicious")
CODES1 = frozenset({"otx", "abusech", "spamhaus", "misp", "internal", "partner"})
CODES2 = frozenset({"CLEAR", "GREEN", "AMBER", "RED"})
CODES3 = frozenset({"domain", "ipv4", "url", "hash"})
MAX_TIME = 4_102_444_800
MAX_NUM = 100
_ID_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_-")
_TOKEN_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-_/:")


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def _ident(value):
    if not isinstance(value, str):
        raise Rejected("bad:iid")
    token = value.strip()
    if not 1 <= len(token) <= 64:
        raise Rejected("bad:iid")
    if any(ch not in _ID_CHARS for ch in token):
        raise Rejected("bad:iid")
    return token


def _token(value):
    if not isinstance(value, str):
        raise Rejected("bad:indicator")
    token = value.strip().lower()
    if not 1 <= len(token) <= 64:
        raise Rejected("bad:indicator")
    if any(ch not in _TOKEN_CHARS for ch in token):
        raise Rejected("bad:indicator")
    return token


def _int(value, field, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        raise Rejected("bad:" + field)
    if not low <= value <= high:
        raise Rejected("bad:" + field)
    return int(value)


def _code(value, allowed, field, upper=False):
    if not isinstance(value, str):
        raise Rejected("bad:" + field)
    token = value.strip()
    token = token.upper() if upper else token.lower()
    if token not in allowed:
        raise Rejected("bad:" + field)
    return token


def _label(value):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        if value not in (0, 1):
            raise Rejected("bad:malicious")
        return int(value)
    if isinstance(value, str) and value.strip() in ("0", "1"):
        return int(value.strip())
    raise Rejected("bad:malicious")


def normalize_record(raw, meter=None):
    """Validate one raw row and return its canonical form."""
    if not isinstance(raw, dict):
        bump(meter, "ingest_ops", len(SCHEMA))
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
        value = raw[name]
        if name == "iid":
            out[name] = _ident(value)
        elif name == "seen":
            out[name] = _int(value, name, 1, MAX_TIME)
        elif name == "indicator":
            out[name] = _token(value)
        elif name == "feed":
            out[name] = _code(value, CODES1, name)
        elif name == "tlp":
            out[name] = _code(value, CODES2, name, True)
        elif name == "kind":
            out[name] = _code(value, CODES3, name)
        elif name == "confidence":
            out[name] = _int(value, name, 0, MAX_NUM)
        else:
            out[name] = _label(value)
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, dropping duplicates and malformed rows."""
    accepted = []
    rejected = []
    seen = set()
    for position, raw in enumerate(rows):
        try:
            record = normalize_record(raw, meter)
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
            continue
        bump(meter, "ingest_ops")
        if record["iid"] in seen:
            rejected.append({"index": position, "reason": "duplicate:iid"})
            continue
        seen.add(record["iid"])
        accepted.append(record)
    return {"accepted": accepted, "rejected": rejected}
