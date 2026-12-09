"""Deterministic cyber threat intel corpus used by the acceptance checks.

The corpus is generated from a seed only, so every check that names the same
seed and sizes sees exactly the same rows.
"""

import random

TOKENS = tuple("i%03d.ioc" % index for index in range(36))
CODES1 = ("otx", "abusech", "spamhaus", "misp", "internal", "partner")
CODES2 = ("CLEAR", "GREEN", "AMBER", "RED")
CODES3 = ("domain", "ipv4", "url", "hash")
WATCH_CODES1 = frozenset({"misp", "spamhaus"})
RISK_CODES2 = frozenset({"AMBER", "RED"})
RISK_CODES3 = frozenset({"hash", "url"})
BAND_EDGES = ((40, 70, 90))
NUMS = ((12, 33, 55, 78, 93, 99))
TOP_BAND = "g3"


def band_of(number):
    for position, edge in enumerate(BAND_EDGES):
        if number < edge:
            return "g" + str(position)
    return "g3"


def _row(rnd, position, tokens, watched, dirty, noise):
    token = tokens[rnd.randrange(len(tokens))]
    c1 = rnd.choice(CODES1)
    c2 = rnd.choice(CODES2)
    c3 = rnd.choice(CODES3)
    number = rnd.choice(NUMS)
    points = (
        int(c1 in WATCH_CODES1)
        + int(c2 in RISK_CODES2)
        + int(c3 in RISK_CODES3)
        + int(band_of(number) == TOP_BAND)
        + int(watched[token])
    )
    label = 1 if points >= 3 else 0
    if rnd.random() < noise:
        label ^= 1
    token_raw = token.upper() if rnd.random() < dirty else token
    c1_raw = " " + c1.upper() + " " if rnd.random() < dirty else c1
    c2_raw = c2.lower() if rnd.random() < dirty else c2
    c3_raw = c3.upper() if rnd.random() < dirty else c3
    return {
        "iid": "iid%05d" % position,
        "seen": 1_700_000_000 + position,
        "indicator": token_raw,
        "feed": c1_raw,
        "tlp": c2_raw,
        "kind": c3_raw,
        "confidence": number,
        "malicious": label,
    }


def make_corpus(seed, rows, queries, dirty=0.3, noise=0.03, focus=None):
    """Return ``(training_rows, query_rows)`` for one seed.

    ``focus`` limits the query rows to the first ``focus`` tokens, which
    produces a warm, repetitive query stream.
    """
    rnd = random.Random(seed)
    tokens = list(TOKENS)
    watched = {token: position % 4 == 0 for position, token in enumerate(tokens)}
    train = [_row(rnd, position, tokens, watched, dirty, noise) for position in range(rows)]
    query_tokens = tokens[:focus] if focus else tokens
    test = [_row(rnd, position + rows, query_tokens, watched, dirty, noise)
            for position in range(queries)]
    return train, test


def truth_of(rows):
    return {row["iid"]: row["malicious"] for row in rows}


def quality(decisions, truth):
    """Return ``(recall, precision, f1)`` of the flag column."""
    tp = fp = fn = 0
    for hit in decisions:
        wanted = truth.get(hit["iid"], 0)
        if hit["flag"] and wanted:
            tp += 1
        elif hit["flag"]:
            fp += 1
        elif wanted:
            fn += 1
    recall = tp / (tp + fn) if tp + fn else 0.0
    precision = tp / (tp + fp) if tp + fp else 0.0
    f1 = 0.0 if recall + precision == 0.0 else 2.0 * recall * precision / (recall + precision)
    return recall, precision, f1


def malformed_rows(count, seed=9001):
    """Rows that a strict reader must refuse."""
    out = []
    for position in range(count):
        kind = position % 6
        row = {
            "iid": "m%05d" % position,
            "seen": 1_700_000_000 + position,
            "indicator": TOKENS[position % 20],
            "feed": CODES1[0],
            "tlp": CODES2[0],
            "kind": CODES3[0],
            "confidence": 88,
            "malicious": 1,
        }
        if kind == 0:
            del row["indicator"]
        elif kind == 1:
            row["tlp"] = "PURPLE"
        elif kind == 2:
            row["confidence"] = -5
        elif kind == 3:
            row["malicious"] = "yes"
        elif kind == 4:
            row["kind"] = "dns-tunnel"
        else:
            row["seen"] = 0
        out.append(row)
    return out
