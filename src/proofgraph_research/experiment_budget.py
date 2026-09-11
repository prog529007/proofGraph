"""Durable admission accounting for trusted model invocation adapters.

Reserve a provider-enforced upper bound BEFORE dispatch, then settle once with
complete usage. Crashes/unknown usage retain the entire reservation. This is
not a provider proxy: callers with alternate credentials can bypass it.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from .experiment_spec import ExperimentError, exact, identifier, integer

FIELDS = ("input_tokens", "output_tokens", "cost_microusd", "model_requests")


def amounts(value):
    exact(value, " ".join(FIELDS), "model budget")
    for key in FIELDS:
        integer(value[key], 0, 2**53 - 1, key)
    return value


class ModelBudget:
    def __init__(self, path):
        self.path = Path(path)

    @classmethod
    def create(cls, path, limits):
        amounts(limits)
        path = Path(path)
        # Never reset an existing ledger, including an interrupted creation.
        with path.open("xb"):
            pass
        path.chmod(0o600)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE limits (name TEXT PRIMARY KEY, amount INTEGER NOT NULL)")
            db.executemany("INSERT INTO limits VALUES (?, ?)", limits.items())
            db.execute("CREATE TABLE calls (id TEXT PRIMARY KEY, role TEXT NOT NULL, state TEXT NOT NULL, "
                       "input_tokens INTEGER, output_tokens INTEGER, cost_microusd INTEGER, model_requests INTEGER)")
        return cls(path)

    @contextmanager
    def transaction(self):
        # mode=rw prevents a typo or missing ledger from creating a fresh budget.
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True, timeout=30)
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        finally:
            db.close()  # Roll back unfinished transactions, including cancellation.

    @staticmethod
    def _snapshot(db):
        limits = dict(db.execute("SELECT name, amount FROM limits"))
        rows = list(db.execute("SELECT id, role, state, input_tokens, output_tokens, cost_microusd, model_requests FROM calls ORDER BY id"))
        charged = {key: sum(row[index + 3] for row in rows) for index, key in enumerate(FIELDS)}
        return {"limits": limits, "charged": charged,
                "remaining": {key: limits[key] - charged[key] for key in FIELDS},
                "calls": [{"id": row[0], "role": row[1], "state": row[2],
                           "amounts": dict(zip(FIELDS, row[3:], strict=True))} for row in rows],
                "coverage": "admitted_calls_only"}

    def reserve(self, call_id, role, upper_bound):
        identifier(call_id)
        identifier(role)
        amounts(upper_bound)
        if upper_bound["model_requests"] != 1:
            raise ExperimentError("each dispatch reserves exactly one model request")
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM calls WHERE id=?", (call_id,)).fetchone():
                raise ExperimentError("call ID already spent; retries need new IDs and budget")
            snapshot = self._snapshot(db)
            if any(call["state"] == "breached" for call in snapshot["calls"]):
                raise ExperimentError("ledger permanently breached")
            remaining = snapshot["remaining"]
            if any(upper_bound[key] > remaining[key] for key in FIELDS):
                raise ExperimentError("shared model budget exhausted")
            db.execute("INSERT INTO calls VALUES (?, ?, 'reserved', ?, ?, ?, ?)",
                       (call_id, role, *(upper_bound[key] for key in FIELDS)))

    def settle(self, call_id, actual):
        amounts(actual)
        breached = False
        with self.transaction() as db:
            row = db.execute("SELECT state, input_tokens, output_tokens, cost_microusd, model_requests FROM calls WHERE id=?", (call_id,)).fetchone()
            if row is None or row[0] != "reserved":
                raise ExperimentError("only a reserved call can be settled once")
            if actual["model_requests"] != 1:
                raise ExperimentError("settlement must account for one dispatched request")
            breached = any(actual[key] > row[index + 1] for index, key in enumerate(FIELDS))
            db.execute("UPDATE calls SET state=?, input_tokens=?, output_tokens=?, cost_microusd=?, model_requests=? WHERE id=?",
                       ("breached" if breached else "settled", *(actual[key] for key in FIELDS), call_id))
        if breached:
            raise ExperimentError("provider usage exceeded reservation; ledger permanently breached")

    def snapshot(self):
        with self.transaction() as db:
            return self._snapshot(db)
