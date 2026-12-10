"""Verdict scoring: rank observations by how their attribute counters look.

Contract
--------
``score_record(index, cache, record, meter=None) -> (float, [[family, value], ...])``
    The score of one canonical record together with the five keys it used, in
    :data:`FAMILIES` order.  Every key is read through the cache first; a miss
    reads the index and fills the cache.

``decide(index, cache, records, meter=None) -> [{"iid", "flag", "score",
"keys"}, ...]``
    One entry per input record.  The ``FLAG_BUDGET`` share of records with the
    highest scores gets ``flag=True``.  Ties break on ``iid`` so the outcome
    does not depend on the order the rows arrived in.
"""

from __future__ import annotations

import math

from .index import FAMILIES, key_of
from .ingest import bump

FLAG_BUDGET = 0.295
ALPHA = 8.0
WEIGHTS = {"indicator": 1.0, "feed": 1.0, "tlp": 1.0, "kind": 1.0, "band": 1.0}


def _log_odds(stat, prior):
    """Shrunk log-odds of the key's positive rate against the model prior."""
    n = int(stat["n"])
    f = int(stat["f"])
    rate = (f + ALPHA * prior) / (n + ALPHA)
    rate = min(1.0 - 1e-6, max(1e-6, rate))
    base = prior / (1.0 - prior)
    return math.log(rate / (1.0 - rate)) - math.log(base)


def score_record(index, cache, record, meter=None):
    """Score one record from the counters of its five attribute keys."""
    prior = index.prior()
    total = 0.0
    keys = []
    for family in FAMILIES:
        value = key_of(family, record)
        stat = None
        if cache is not None:
            stat = cache.lookup(family, value, meter)
        if stat is None:
            bump(meter, "query_ops", 3)
            bump(meter, "index_probes")
            stat = index.examine(family, value, meter)
            if cache is not None:
                cache.store(family, value, stat, meter)
        total += WEIGHTS[family] * _log_odds(stat, prior)
        keys.append([family, value])
    return round(total, 6), keys


def decide(index, cache, records, meter=None):
    """Score every record and flag the riskiest share within the budget."""
    hits = []
    for record in records:
        score, keys = score_record(index, cache, record, meter)
        hits.append({"iid": record["iid"], "flag": False, "score": score, "keys": keys})
    if not hits:
        return hits
    budget = max(1, int(math.ceil(len(hits) * FLAG_BUDGET)))
    order = sorted(range(len(hits)),
                   key=lambda position: (-hits[position]["score"], hits[position]["iid"]))
    for position in order[:budget]:
        hits[position]["flag"] = True
    return hits
