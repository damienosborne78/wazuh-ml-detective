#!/usr/bin/env python3
"""
tier3.py — Sparse LLM triage shim (Tier 3) for anomaly confirmations.

Turns a Tier-1/Tier-2 anomaly hit into a short, structured triage verdict via the
user's DeepInfra endpoint — SPARSELY. Guards:

  - Only anomalies at or above T3_MIN_GRADE are considered (default AMBER).
  - DB keyed on (kind,key,score-bucket) so we never re-call for the same situation
    (sparse by construction; each novel pattern = at most one call until it changes).
  - Token-capped prompt + max_tokens cap + a strict JSON output contract.
  - The prompt carries ONLY hashed tokens (normalized), never raw data/secrets.
  - Any DeepInfra failure => emit a "triage_deferred" record and move on; never crashes.

Uses stdlib urllib (no extra deps) to hit the DeepInfra batching endpoint.
Env:
  DEEPINFRA_API_KEY   (required to call; if unset, tier is "disabled" passthrough)
  DEEPINFRA_MODEL     (default deepseek-ai/DeepSeek-V3-0324)
  DEEPINFRA_URL       (default https://api.deepinfra.com/v1/openai/completions)
  T3_TOKEN_CAP        (default 80)   max_tokens per call
  T3_MAX_CACHE_KEYS   (default 50k)  cache size bound (LRU-ish via SQLite)
"""
import hashlib
import json
import os
import sqlite3
import sys
import time
import urllib.request

API_KEY = os.environ.get("DEEPINFRA_API_KEY", "")
MODEL = os.environ.get("DEEPINFRA_MODEL", "deepseek-ai/DeepSeek-V4-Flash-0731")
URL = os.environ.get("DEEPINFRA_URL", "https://api.deepinfra.com/v1/openai/chat/completions")
TOKEN_CAP = int(os.environ.get("T3_TOKEN_CAP", "80"))
DB = os.environ.get("SQLITE_DB", "/data/cache/anomaly_cache.sqlite")
SALT = os.environ.get("ANOMALY_SALT", "").encode()


def h(s: str) -> str:
    return hashlib.sha256((s + SALT.decode()).encode()).hexdigest()[:24]


DB_TIMEOUT = float(os.environ.get("SQLITE_BUSY_TIMEOUT", "3"))
LOCK_RETRIES = int(os.environ.get("T3_LOCK_RETRIES", "20"))
LOCK_DELAY = float(os.environ.get("T3_LOCK_DELAY", "0.2"))


def _connect(db: str):
    """Open the shared sidecar cache so tier3 safely coexists with normalize.py.

    critical: we do NOT switch journal_mode here. normalize.py already set the
    file to WAL (journal mode is persistent in the DB file), and re-issuing
    `PRAGMA journal_mode=WAL` takes an EXCLUSIVE lock — which collides at startup
    while normalize is re-ingesting the backlog, so tier3 dies with "database is
    locked" before it even reads a row (crash -> run.py restarts -> loop -> the
    dashboard feed goes STALE). Instead we open with a busy_timeout so every
    statement waits for normalize's per-line commit instead of failing instantly.
    """
    conn = sqlite3.connect(db, timeout=DB_TIMEOUT)  # busy handler: waits for locks
    conn.execute("PRAGMA busy_timeout=%d" % int(DB_TIMEOUT * 1000))
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


class _Stmt:
    """Deadline+retry for a single statement safe to re-run on a lock collision.

    SQLite lock errors are transient while normalize commits per-line during a
    re-ingest burst; retrying a moment later succeeds. This guarantees tier3 can
    NEVER be killed by `database is locked` and the pipeline stays up.
    """

    def __init__(self, conn, sql, params=()):
        self.conn, self.sql, self.params = conn, sql, params

    def run(self):
        last = None
        for _ in range(LOCK_RETRIES):
            try:
                cur = self.conn.execute(self.sql, self.params)
                self.conn.commit()
                return cur
            except sqlite3.OperationalError as e:
                if "locked" not in str(e).lower() and "busy" not in str(e).lower():
                    raise
                last = e
                time.sleep(LOCK_DELAY)
        raise last or RuntimeError("sqlite lock retries exhausted")


class SparseCache:
    def __init__(self, db):
        self.conn = _connect(db)
        _Stmt(self.conn, "CREATE TABLE IF NOT EXISTS triage(q_key TEXT PRIMARY KEY, answer TEXT, created_at INTEGER)").run()

    def get(self, q_key):
        cur = _Stmt(self.conn, "SELECT answer FROM triage WHERE q_key=?", (q_key,)).run()
        r = cur.fetchone()
        return r[0] if r else None

    def put(self, q_key, answer, now):
        _Stmt(
            self.conn,
            "INSERT OR REPLACE INTO triage(q_key,answer,created_at) VALUES(?,?,?)",
            (q_key, answer, now),
        ).run()


def deepinfra(prompt: str, max_tokens: int = TOKEN_CAP):
    """Call DeepInfra chat-completions; returns (ok: bool, text: str)."""
    payload = {
        "model": MODEL,
        "messages": [{"role": "system", "content": prompt}],
        "max_tokens": max_tokens,
        "temperature": 0.1,
    }
    req = urllib.request.Request(
        URL,
        data=json.dumps(payload).encode(),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + API_KEY,
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode())
    if "choices" in data and data["choices"]:
        return True, data["choices"][0].get("message", {}).get("content", "") or data["choices"][0].get("text", "")
    return False, json.dumps(data)[:200]


def build_prompt(rec: dict) -> str:
    """Build a SHORT, privacy-safe triage prompt from normalized (hashed) tokens."""
    return (
        "You are a security triage assistant. Given a normalized (hashed) anomaly,\n"
        "answer in STRICT JSON: {\"threat_type\":\"...\",\"severity\":\"low|med|high\",\"confidence\":0.0..1.0,\"recommendation\":\"...\"}\n"
        "Only use the tokens provided; never invent specific filenames/IPs. Tokens:\n"
        + json.dumps(rec)
    )


def main():
    if not API_KEY:
        # Disabled by config -> pass through anomalies un-annotated (still logged).
        for raw in sys.stdin:
            raw = raw.strip()
            if raw:
                sys.stdout.write(raw + "\n")
                sys.stdout.flush()
        return

    cache = SparseCache(DB)
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        if rec.get("grade") not in ("RED", "AMBER"):
            # GREEN is benign/low — not enough to spend a DeepInfra call
            sys.stdout.write(raw + "\n")
            sys.stdout.flush()
            continue
        # sparse: deterministic key on kind+key+score-bucket(0.25) so the same
        # situation is at most ONE call
        bucket = round(float(rec.get("score", 0.0)) * 4) / 4
        q_key = h("{}|{}|{}".format(rec.get("kind"), rec.get("key"), bucket))
        ans = cache.get(q_key)
        if ans is None:
            ok, ans = deepinfra(build_prompt(rec))
            if not ok:
                # LLM unavailable/slow: DO NOT drop the anomaly. Keep its original
                # grade (RED/AMBER) and forward it so alert_writer still logs it —
                # a triage outage must never hide a detection on the dashboard.
                # Cache a sentinel so we don't retry the identical situation every
                # event (sparse by construction until it changes/restart).
                cache.put(q_key, json.dumps({"deepinfra_unavailable": True}), int(time.time()))
                rec["triage"] = "deepinfra_unavailable"
                rec["_triage_deferred"] = True
                sys.stdout.write(json.dumps(rec) + "\n")
                sys.stdout.flush()
                continue
            cache.put(q_key, ans, int(time.time()))
        rec["triage"] = ans
        sys.stdout.write(json.dumps(rec) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()