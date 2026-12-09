"""Intake: turn raw cyber threat intel rows into canonical observations.

Contract
--------
``SCHEMA``
    The canonical key tuple, in order: iid, seen, indicator, feed, tlp, kind, confidence, malicious.  ``CODES1``,
    ``CODES2`` and ``CODES3`` are the accepted code sets.

``normalize_record(raw, meter=None) -> dict``
    Returns a fresh mapping with the keys in :data:`SCHEMA`.  Strings are
    stripped and case-canonicalised (``feed``/``kind``/``indicator`` lower,
    ``tlp`` upper); code fields must belong to their code set, ``seen`` must
    lie in ``(0, MAX_TIME]``, ``confidence`` in ``[0, MAX_NUM]`` and
    ``malicious`` must be ``0`` or ``1``.  Anything else raises
    :class:`Rejected`.  One ``ingest_ops`` unit per schema field examined.

``ingest_batch(rows, meter=None) -> {"accepted": [record, ...],
"rejected": [{"index": int, "reason": str}, ...]}``
    Normalises every row once.
"""

from __future__ import annotations

SCHEMA = ("iid", "seen", "indicator", "feed", "tlp", "kind", "confidence", "malicious")
CODES1 = frozenset({"otx", "abusech", "spamhaus", "misp", "internal", "partner"})
CODES2 = frozenset({"CLEAR", "GREEN", "AMBER", "RED"})
CODES3 = frozenset({"domain", "ipv4", "url", "hash"})
MAX_TIME = 4_102_444_800
MAX_NUM = 100

TEXT_FIELDS = ("iid", "indicator", "feed", "tlp", "kind")
LOWER_FIELDS = ("indicator", "feed", "kind")


class Rejected(ValueError):
    """Raised when a raw row cannot be turned into a canonical observation."""


def bump(meter, key, n=1):
    """Add ``n`` to ``meter[key]`` when a meter is supplied."""
    if meter is not None:
        meter[key] = meter.get(key, 0) + n


def normalize_record(raw, meter=None):
    """Check one raw row and return its canonical form."""
    if not isinstance(raw, dict):
        raise Rejected("not-a-mapping")
    out = {}
    for name in SCHEMA:
        bump(meter, "ingest_ops")
        if name not in raw:
            raise Rejected("missing:" + name)
        value = raw[name]
        if name in TEXT_FIELDS:
            if not isinstance(value, str):
                raise Rejected("bad:" + name)
            value = value.strip()
            if not value or len(value) > 64:
                raise Rejected("bad:" + name)
            if name in LOWER_FIELDS:
                value = value.lower()
            elif name == "tlp":
                value = value.upper()
        else:
            if not isinstance(value, int) or isinstance(value, bool):
                raise Rejected("bad:" + name)
        out[name] = value
    if out["feed"] not in CODES1:
        raise Rejected("bad:feed")
    if out["tlp"] not in CODES2:
        raise Rejected("bad:tlp")
    if out["kind"] not in CODES3:
        raise Rejected("bad:kind")
    if not 0 < out["seen"] <= MAX_TIME:
        raise Rejected("bad:seen")
    if not 0 <= out["confidence"] <= MAX_NUM:
        raise Rejected("bad:confidence")
    if out["malicious"] not in (0, 1):
        raise Rejected("bad:malicious")
    return out


def ingest_batch(rows, meter=None):
    """Normalise a batch of raw rows, keeping the ones that parse."""
    accepted = []
    rejected = []
    for position, raw in enumerate(rows):
        try:
            accepted.append(normalize_record(raw, meter))
        except Rejected as exc:
            rejected.append({"index": position, "reason": str(exc)})
    return {"accepted": accepted, "rejected": rejected}
