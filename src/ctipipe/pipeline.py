"""Pipeline: the entry point that wires intake, index, cache, query, report.

Contract
--------
``Pipeline()``
    Empty model.

``Pipeline.ingest(rows) -> {"accepted": int, "rejected": int}``
    Normalises a batch once and folds the accepted observations into the
    index.  Rejected rows leave no trace in the model.  Whenever the ledger
    grows, the read-through cache is flushed so stale counters can no
    longer be fetched.

``Pipeline.query(rows) -> [hit, ...]``
    One decision per query row.

``Pipeline.snapshot() -> bytes``
    One byte string for the whole model state; independent of arrival order.

``Pipeline.metrics() -> dict``
    Counter mapping.

``Pipeline.report(truth=None) -> dict``
    :func:`report.build` over the last decisions, plus the snapshot size
    under ``"bytes"``.
"""

from __future__ import annotations

from . import cache as cache_module
from . import index as index_module
from . import ingest
from . import query as query_module
from . import report as report_module
from .ingest import bump

HEADER = b"CTP1"


class Pipeline:
    """Model state for one observation corpus."""

    def __init__(self):
        self._index = index_module.Index()
        self._cache = cache_module.Cache(self._index)
        self._meter = {}
        self._hits = []

    @property
    def index(self):
        return self._index

    @property
    def cache(self):
        return self._cache

    def ingest(self, rows):
        rows = list(rows)
        batch = ingest.ingest_batch(rows, self._meter)
        accepted = batch["accepted"]
        for record in accepted:
            self._index.add(record, self._meter)
        if accepted:
            self._cache.clear()
        bump(self._meter, "rows_seen", len(rows))
        bump(self._meter, "accepted", len(accepted))
        bump(self._meter, "rejected", len(batch["rejected"]))
        return {"accepted": len(accepted), "rejected": len(batch["rejected"])}

    def query(self, rows):
        rows = list(rows)
        self._hits = query_module.decide(self._index, self._cache, rows, self._meter)
        bump(self._meter, "queries_seen", len(rows))
        return self._hits

    def metrics(self):
        return dict(self._meter)

    def snapshot(self):
        return self._index.dump()

    def report(self, truth=None):
        metrics = dict(self._meter)
        metrics["entries"] = self._index.entries()
        summary = report_module.build(self._hits, truth, metrics)
        summary["bytes"] = len(self.snapshot())
        return summary


def run(rows, queries, truth=None):
    """Ingest a batch, answer the queries and summarise one run."""
    pipe = Pipeline()
    pipe.ingest(rows)
    hits = pipe.query(queries)
    summary = pipe.report(truth)
    return {"decisions": hits, "report": summary, "snapshot": pipe.snapshot()}
