"""Verdict scoring: decide which observations are worth a hit.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the keys it used.  The
    score is the modelled probability of a positive verdict; the model
    learns, per attribute value, whether that value contributes one point
    of risk, and scores a record by the empirical positive rate of its
    total point count.

``decide(index, cache, records, meter=None) -> [{"iid", "flag", "score",
"keys"}, ...]``
    One entry per input record.  Rows that fail normalisation are skipped:
    they keep their slot with a neutral, unflagged entry so the remaining
    answers stay aligned with their rows.
"""

from __future__ import annotations

import math

from .index import FAMILIES, key_of
from .ingest import Rejected, bump, normalize_record

FLAG_THRESHOLD = 0.5
SMOOTH = 5.0
MAX_ROUNDS = 25
MIN_RATE = 1e-6


def _split_bits(cells, prior):
    """Initial 0/1 assignment for one family's values from their rates.

    ``cells`` maps value -> [n, positives].  One-dimensional two-means over
    the smoothed rates; the higher-rate group earns the risk point.
    """
    items = sorted(
        ((value, (pos + SMOOTH * prior) / (n + SMOOTH), n)
         for value, (n, pos) in cells.items()),
        key=lambda item: (item[1], item[0]),
    )
    best = None
    for cut in range(1, len(items)):
        low, high = items[:cut], items[cut:]
        n0 = sum(item[2] for item in low)
        n1 = sum(item[2] for item in high)
        q0 = sum(item[1] * item[2] for item in low) / n0
        q1 = sum(item[1] * item[2] for item in high) / n1
        sse = (sum(item[2] * (item[1] - q0) ** 2 for item in low)
               + sum(item[2] * (item[1] - q1) ** 2 for item in high))
        if best is None or sse < best[0]:
            best = (sse, cut)
    if best is None:
        return {items[0][0]: 0} if items else {}
    cut = best[1]
    bits = {item[0]: 0 for item in items[:cut]}
    bits.update({item[0]: 1 for item in items[cut:]})
    return bits


def _isotonic(counts):
    """Monotone (non-decreasing) positive rates per point total.

    Pool-adjacent-violators over the per-total counts; more risk points may
    not lower the modelled rate, which also fixes the otherwise symmetric
    all-bits-inverted optimum.
    """
    blocks = []
    for n, pos in counts:
        blocks.append([float(pos), float(n), 1])  # positives, sightings, totals covered
        while len(blocks) >= 2:
            p0, n0, s0 = blocks[-2]
            p1, n1, s1 = blocks[-1]
            if (p0 + 1.0) / (n0 + 2.0) <= (p1 + 1.0) / (n1 + 2.0):
                break
            blocks[-2:] = [[p0 + p1, n0 + n1, s0 + s1]]
    rates = []
    for pos, n, span in blocks:
        rates.extend([(pos + 1.0) / (n + 2.0)] * span)
    return rates


def _fit(index):
    """Learn per-value risk bits and the per-total positive-rate table.

    Deterministic: records are folded in sorted canonical order and every
    tie keeps the current assignment, so the outcome depends only on the
    multiset of observations, never on arrival order.
    """
    records = getattr(index, "records", None) or []
    prior = index.prior() if hasattr(index, "prior") else 0.15
    rows = sorted(
        (tuple(key_of(family, rec) for family in FAMILIES), rec["malicious"])
        for rec in records
    )
    cells = {family: {} for family in FAMILIES}
    for values, label in rows:
        for position, family in enumerate(FAMILIES):
            cell = cells[family].setdefault(values[position], [0, 0])
            cell[0] += 1
            cell[1] += label
    bits = {family: _split_bits(cells[family], prior) for family in FAMILIES}
    span = len(FAMILIES)
    counts = [[0, 0] for _ in range(span + 1)]
    for _ in range(MAX_ROUNDS):
        for cell in counts:
            cell[0] = 0
            cell[1] = 0
        totals = []
        for values, label in rows:
            k = sum(bits[family].get(values[p], 0) for p, family in enumerate(FAMILIES))
            totals.append(k)
            counts[k][0] += 1
            counts[k][1] += label
        rate = _isotonic(counts)
        logp = [_log(rate[k]) for k in range(span + 1)]
        changed = False
        for position, family in enumerate(FAMILIES):
            # per value: counts by (points from the other families, label)
            per_value = {}
            for (values, label), k in zip(rows, totals):
                rest = k - bits[family].get(values[position], 0)
                bucket = per_value.setdefault(values[position],
                                              [[0, 0] for _ in range(span)])
                bucket[rest][label] += 1
            for value, bucket in per_value.items():
                scores = [0.0, 0.0]
                for rest in range(span):
                    n0, n1 = bucket[rest]
                    if n0:
                        scores[0] += n0 * _log1m(rate[rest])
                        scores[1] += n0 * _log1m(rate[rest + 1])
                    if n1:
                        scores[0] += n1 * logp[rest]
                        scores[1] += n1 * logp[rest + 1]
                want = 1 if scores[1] > scores[0] else 0
                if bits[family].get(value, 0) != want:
                    bits[family][value] = want
                    changed = True
        if not changed:
            break
    for cell in counts:
        cell[0] = 0
        cell[1] = 0
    for values, label in rows:
        k = sum(bits[family].get(values[p], 0) for p, family in enumerate(FAMILIES))
        counts[k][0] += 1
        counts[k][1] += label
    rate = _isotonic(counts)
    return {"bits": bits, "rate": rate}


def _log(p):
    p = min(max(p, MIN_RATE), 1.0 - MIN_RATE)
    return math.log(p)


def _log1m(p):
    p = min(max(p, MIN_RATE), 1.0 - MIN_RATE)
    return math.log(1.0 - p)


def _model(index):
    model = getattr(index, "_bit_model", None)
    if model is None:
        model = _fit(index)
        index._bit_model = model
    return model


def score_record(index, cache, record, meter=None):
    """Modelled probability of a positive verdict for one record."""
    model = _model(index)
    keys = []
    points = 0
    for family in FAMILIES:
        value = key_of(family, record)
        keys.append([family, value])
        stat = cache.lookup(family, value, meter) if cache is not None else None
        if stat is None:
            stat = index.examine(family, value, meter)
            if cache is not None:
                cache.store(family, value, stat, meter)
        points += model["bits"].get(family, {}).get(value, 0)
    score = model["rate"][points]
    return score, keys


def decide(index, cache, records, meter=None):
    """Flag every record whose cohort looks positive enough."""
    hits = []
    for raw in records:
        try:
            record = normalize_record(raw)
        except Rejected:
            bump(meter, "queries_rejected")
            iid = raw.get("iid") if isinstance(raw, dict) else None
            hits.append({"iid": iid, "flag": False, "score": 0.0, "keys": []})
            continue
        score, keys = score_record(index, cache, record, meter)
        bump(meter, "queries_answered")
        hits.append({"iid": record["iid"], "flag": score > FLAG_THRESHOLD,
                     "score": score, "keys": keys})
    return hits
