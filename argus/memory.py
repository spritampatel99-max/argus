#!/usr/bin/env python3
"""
Memory: persistent facts and run history for Argus (SQLite).

Facts are key/value observations the planner accumulates during a run
(open ports, discovered URLs, credentials, flags...). They survive restarts
so later runs can resume context.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


_SECRET_KEY = re.compile(r"(password|passwd|token|secret|api[_-]?key|cookie|credential|private[_-]?key)", re.I)


def _is_secret_key(key: str) -> bool:
    return bool(_SECRET_KEY.search(str(key)))


class Memory:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path) if db_path else Path(__file__).resolve().parent.parent / "evidence" / "memory.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS facts (
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                source TEXT DEFAULT '',
                target TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                PRIMARY KEY (key, target)
            )"""
        )
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                goal TEXT,
                target TEXT,
                status TEXT,
                summary TEXT,
                started_at TEXT,
                finished_at TEXT
            )"""
        )
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS solves (
                solve_id TEXT PRIMARY KEY,
                target TEXT,
                goal TEXT,
                summary TEXT,
                facts_json TEXT,
                created_at TEXT
            )"""
        )
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS lessons (
                signature TEXT PRIMARY KEY,
                tool TEXT,
                reason TEXT,
                remedy TEXT,
                attempts INTEGER DEFAULT 0,
                successes INTEGER DEFAULT 0,
                updated_at TEXT
            )"""
        )
        self._conn.commit()

    # ------------------------------------------------------------------ facts
    def set_fact(self, key: str, value: Any, target: str = "", source: str = "") -> None:
        if _is_secret_key(key):
            return  # credentials stay in the in-run Context only, never at rest
        if not isinstance(value, str):
            value = json.dumps(value, default=str)
        self._conn.execute(
            "INSERT OR REPLACE INTO facts (key, value, source, target, created_at) VALUES (?, ?, ?, ?, ?)",
            (key, value, source, target, _now()),
        )
        self._conn.commit()

    def get_fact(self, key: str, target: str = "") -> Optional[str]:
        row = self._conn.execute(
            "SELECT value FROM facts WHERE key=? AND target=?", (key, target)
        ).fetchone()
        return row[0] if row else None

    def facts_for(self, target: str) -> Dict[str, str]:
        rows = self._conn.execute(
            "SELECT key, value FROM facts WHERE target=? ORDER BY created_at", (target,)
        ).fetchall()
        return {k: v for k, v in rows}

    def all_facts(self, limit: int = 200) -> List[Dict[str, str]]:
        rows = self._conn.execute(
            "SELECT key, value, source, target, created_at FROM facts ORDER BY created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {"key": k, "value": v, "source": s, "target": t, "created_at": c}
            for k, v, s, t, c in rows
        ]

    # ------------------------------------------------------------------- runs
    def start_run(self, run_id: str, goal: str, target: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO runs (run_id, goal, target, status, summary, started_at) VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, goal, target, "running", "", _now()),
        )
        self._conn.commit()

    def finish_run(self, run_id: str, status: str, summary: str) -> None:
        self._conn.execute(
            "UPDATE runs SET status=?, summary=?, finished_at=? WHERE run_id=?",
            (status, summary, _now(), run_id),
        )
        self._conn.commit()

    def recent_runs(self, limit: int = 20) -> List[Dict[str, str]]:
        rows = self._conn.execute(
            "SELECT run_id, goal, target, status, summary, started_at, finished_at FROM runs ORDER BY started_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        keys = ["run_id", "goal", "target", "status", "summary", "started_at", "finished_at"]
        return [dict(zip(keys, r)) for r in rows]

    # ----------------------------------------------------------------- solves
    def save_solve(self, target: str, goal: str, summary: str, facts: Dict[str, Any]) -> str:
        import uuid

        solve_id = uuid.uuid4().hex[:12]
        self._conn.execute(
            "INSERT INTO solves (solve_id, target, goal, summary, facts_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (solve_id, target, goal, summary, json.dumps({k: v for k, v in facts.items() if not _is_secret_key(k)}, default=str), _now()),
        )
        self._conn.commit()
        return solve_id

    def solve_search(self, query: str, limit: int = 5) -> List[Dict[str, Any]]:
        like = f"%{query}%"
        rows = self._conn.execute(
            "SELECT solve_id, target, goal, summary, facts_json, created_at FROM solves "
            "WHERE goal LIKE ? OR summary LIKE ? OR facts_json LIKE ? OR target LIKE ? "
            "ORDER BY created_at DESC LIMIT ?",
            (like, like, like, like, limit),
        ).fetchall()
        out = []
        for sid, target, goal, summary, facts_json, created in rows:
            out.append({"solve_id": sid, "target": target, "goal": goal, "summary": summary, "facts": json.loads(facts_json or "{}"), "created_at": created})
        return out

    def close(self) -> None:
        self._conn.close()

    # ---------------------------------------------------------------- lessons
    def record_lesson(self, signature: str, tool: str, reason: str, remedy: str, success: bool) -> None:
        row = self._conn.execute("SELECT attempts, successes, remedy FROM lessons WHERE signature=?", (signature,)).fetchone()
        attempts, successes = (row[0] + 1, row[1] + (1 if success else 0)) if row else (1, 1 if success else 0)
        if row and row[1] > 0 and not success and "give up" in remedy.lower():
            remedy = row[2]  # never overwrite a proven remedy with "give up"
        self._conn.execute(
            "INSERT OR REPLACE INTO lessons (signature, tool, reason, remedy, attempts, successes, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (signature, tool, reason, remedy, attempts, successes, _now()),
        )
        self._conn.commit()

    def find_lesson(self, signature: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            "SELECT signature, tool, reason, remedy, attempts, successes FROM lessons WHERE signature=?", (signature,)
        ).fetchone()
        if not row:
            return None
        keys = ["signature", "tool", "reason", "remedy", "attempts", "successes"]
        return dict(zip(keys, row))

    def lessons(self, limit: int = 50) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT signature, tool, reason, remedy, attempts, successes FROM lessons ORDER BY updated_at DESC LIMIT ?", (limit,)
        ).fetchall()
        keys = ["signature", "tool", "reason", "remedy", "attempts", "successes"]
        return [dict(zip(keys, r)) for r in rows]
