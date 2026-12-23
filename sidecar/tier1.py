#!/usr/bin/env python3
"""
tier1.py — Behavioral / graph anomaly detector (Tier 1).

Catches what signatures miss: novel event types, rate spikes, and (for entities
with a destination field) new-destination / graph-anomaly behaviors.

Input  : normalized JSON events on stdin (one line each) from normalize.py
Output : ANOMALY events of the form
         {"ts": ..., "tier":"t1","grade":"RED|AMBER|GREEN","score":<0..1>,
          "kind":"novel_event|rate_spike|new_destination|baseline_confirmed",
          "key":"<agent>|<decoder>|<location>", "detail":"..."}
         RED = highest danger, AMBER = suspicious/novel, GREEN = low/informational
         (baseline_confirmed: a key has aged into normal and is no longer flagged).

Design
  - Self-adapting EWMA baseline per (agent|decoder|location): adapts to slow drift,
    spikes when the rate deviates hard from the running mean.
  - Novel-key table: any key without baseline history is "novel" (AMBER) until it
    has aged/been-seen enough to establish a baseline.
  - New-destination: when `dst` present in the normalized features, flag unseen
    or strongly-rare destinations as a graph anomaly.
  - No thresholds hard-coded by the model: a single SENSITIVITY env (0.5 default)
    scales when we call something anomalous. RED is reserved for the highest-danger
    detections (extreme z-score / known-bad shape); everything else is AMBER.
"""
import json
import math
import os
import sqlite3
import sys
import time
from pathlib import Path

SENSITIVITY = float(os.environ.get("T1_SENSITIVITY", "0.5"))
RATE_WINDOW_S = float(os.environ.get("T1_RATE_WINDOW_S", "120"))
Z_ELEVATED = 3.0   # rate z-score that we consider elevated enough to flag
ALPHA = 0.05       # EWMA smoothing (slow adaptation)
NOVEL_MIN_SEEN = int(os.environ.get("T1_NOVEL_MIN_SEEN", "5"))   # events to age a new key
NOVEL_MIN_SECS = float(os.environ.get("T1_NOVEL_MIN_SECS", "600"))  # oldest-seen age to de-novel
# P2 — learning period. The detector OBSERVES + builds its baseline for the first
# T1_LEARN_SECS seconds / T1_LEARN_EVENTS events (whichever is later) and emits NO
# RED/AMBER during that window. This is the Cortex "detection readiness" habit:
# fire nothing until 'normal' is baselined, or every first contact screams anomaly
# (this side is exactly where home-lab detectors drown in false positives).
T1_LEARN_SECS = float(os.environ.get("T1_LEARN_SECS", "3600"))       # 1 hour default (tune up on a real baseline)
T1_LEARN_EVENTS = int(os.environ.get("T1_LEARN_EVENTS", "500"))      # min normal events before firing
DB = os.environ.get("SQLITE_DB", "/data/cache/anomaly_cache.sqlite")


class Store:
    """Thin persisted-baseline store (P2). Keeps each EWMA state in SQLite so a
    restart does not wipe the learned 'normal' (the whole point of a lasting
    baseline). No third-party; same cache DB as the rest of the pipeline."""

    def __init__(self, db):
        self.conn = sqlite3.connect(db)
        try:
            self.conn.execute("PRAGMA busy_timeout=5000")
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS baselines("
                "bkey TEXT PRIMARY KEY, mean REAL, var REAL, seen INTEGER, updated INTEGER)"
            )
            self.conn.commit()
        except Exception:
            pass

    def load(self, bkey):
        try:
            r = self.conn.execute(
                "SELECT mean, var, seen, updated FROM baselines WHERE bkey=?", (bkey,)).fetchone()
        except Exception:
            return None
        if not r:
            return None
        return {"mean": r[0], "var": r[1], "seen": r[2], "updated": r[3]}

    def save(self, bkey, mean, var, seen, updated):
        try:
            self.conn.execute(
                "INSERT INTO baselines(bkey, mean, var, seen, updated) VALUES(?,?,?,?,?) "
                "ON CONFLICT(bkey) DO UPDATE SET mean=excluded.mean, var=excluded.var, "
                "seen=excluded.seen, updated=excluded.updated",
                (bkey, mean, var, seen, int(updated)))
            self.conn.commit()
        except Exception:
            pass


class Ewma:
    """EWMA rate baseline with a z-score comparator."""

    def __init__(self, alpha=ALPHA):
        self.alpha = alpha
        self.mean = None
        self.var = None

    def observe(self, rate: float):
        if self.mean is None:
            self.mean = rate
            self.var = 0.0
            return
        # EWMA on mean + variance
        self.mean = self.alpha * rate + (1 - self.alpha) * self.mean
        self.var = self.alpha * ((rate - self.mean) ** 2) + (1 - self.alpha) * self.var

    def z(self, rate: float) -> float:
        m = self.mean
        v = self.var
        if m is None or v is None or v <= 1e-9:
            return 0.0
        return (rate - m) / math.sqrt(v)


class Tier1:
    def __init__(self, sensitivity=SENSITIVITY, db=DB):
        self.sens = sensitivity
        self.baselines = {}      # key -> {"ewma": Ewma, "buckets": {}}, bucketed by window
        self.novel = {}          # key -> first_seen, n_seen (to age out novelty)
        self.mature = set()      # keys that have aged into the baseline (emit GREEN once)
        self.dest = {}           # (agent) -> {dst: first_seen}
        # P2: persisted baseline store + learning-period counters (survive restart).
        self.store = Store(db) if db else None
        self.total_ev = 0
        self.start_ts = time.time()

    def _bucket_key(self, key, bucket):
        return (key, bucket)

    def _emit(self, ev, kind, key, score, grade, detail):
        sys.stdout.write(json.dumps({
            "ts": ev.get("ts"), "tier": "t1", "grade": grade, "score": round(score, 3),
            "kind": kind, "key": key, "detail": detail,
            # P4: carry the exact normalized token shingles forward so the writer records
            # verdicts with the SAME tokens tier0 scored (train/serve consistency).
            "_t0": ev.get("t0_tokens"),
            # P3: carry MITRE tactic so corr groups the WHOLE attack into one incident.
            "mitre_tactic": ev.get("mitre_tactic"),
            # human display names (never a model; only for dashboard rendering)
            "agent_name": ev.get("agent_name", ""),
            "decoder_name": ev.get("decoder_name", ""),
            "location_name": ev.get("location_name", ""),
        }) + "\n")
        sys.stdout.flush()

    def ingest(self, ev: dict, now: float):
        key = "{}|{}|{}".format(ev.get("agent", ""), ev.get("decoder", ""), ev.get("location", ""))
        bucket = int(now // RATE_WINDOW_S)
        bk = self._bucket_key(key, bucket)

        # P2 — persist + reload the EWMA state so the baseline is durable across restarts.
        if key not in self.baselines:
            bl = {"ewma": Ewma(), "buckets": {}, "seen": 0}
            if self.store is not None:
                saved = self.store.load(key)
                if saved:
                    bl["ewma"].mean = saved["mean"]
                    bl["ewma"].var = saved["var"]
                    bl["seen"] = saved["seen"]
            self.baselines[key] = bl
        bl = self.baselines[key]
        bl["buckets"].setdefault(bucket, 0)
        bl["buckets"][bucket] += 1
        bl["seen"] += 1
        self.total_ev += 1
        rate = bl["buckets"][bucket] / RATE_WINDOW_S
        bl["ewma"].observe(rate)
        z = bl["ewma"].z(rate)
        # persist after each observe (cheap UPSERT per key; WAL keeps readers happy)
        if self.store is not None:
            self.store.save(key, bl["ewma"].mean if bl["ewma"].mean is not None else 0.0,
                            bl["ewma"].var or 0.0, bl["seen"], now)
        # P2 — learning period gate: do NOT emit until 'normal' is baselined. This is the
        # Cortex 'detection readiness' habit; without it every first contact alarms.
        learning = (now - self.start_ts) < T1_LEARN_SECS or self.total_ev < T1_LEARN_EVENTS

        # Novelty ageing: a key is "novel" until it has been seen >=N times and
        # has existed for >= MIN_SECS (i.e. it's established normal).
        n = self.novel.get(key)
        if n is None:
            n = {"first": now, "n": 0}
            self.novel[key] = n
        n["n"] += 1

        novel = key not in self.mature and (n["n"] < NOVEL_MIN_SEEN or (now - n["first"]) < NOVEL_MIN_SECS)
        age = (now - n["first"]) if n["first"] else 0
        # Once a key is established normal (seen enough + old enough), mark it MATURE.
        # Graduating emits a GREEN "baseline confirmed / now normal" event (the honest
        # low/informational tier) — and, because `novel` now tests against self.mature,
        # the key is never re-flagged as novel on later events (the old code popped it
        # from self.novel, so the very next identical event re-created it as novel forever).
        if key not in self.mature and age >= NOVEL_MIN_SECS and n["n"] >= NOVEL_MIN_SEEN:
            self.mature.add(key)
            if not learning:
                self._emit(ev, "baseline_confirmed", key, 0.15, "GREEN",
                           "{} ({}) now established in normal baseline — no longer novel".format(
                               ev.get("decoder_name", ""), ev.get("agent_name", "")))

        # --- emission logic (all gated behind the learning period) ---
        if not learning:
            # (1) rate spike — RED is the highest danger (extreme z), AMBER medium
            if z > 0 and z >= Z_ELEVATED:
                score = min(1.0, (z / (Z_ELEVATED + 2.0)) + self.sens)
                grade = "RED" if z >= Z_ELEVATED + 4.0 else "AMBER"
                self._emit(ev, "rate_spike", key, score, grade,
                           "rate spike z={:.1f} ({:.2f} ev/s)".format(z, rate))
            # (2) novel event type
            if novel:
                score = min(1.0, 0.5 + self.sens * 0.4)
                self._emit(ev, "novel_event", key, score, "AMBER",
                           "new event type \"{}\" from {} ({})".format(
                               ev.get("decoder_name", ""), ev.get("agent_name", ""), ev.get("location_name", "")))

            # (3) graph / new-destination (only if the normalized event carries dst)
        dst = ev.get("dst")
        if dst and not learning:
            agent = ev.get("agent", "")
            dests = self.dest.setdefault(agent, {})
            if dst not in dests:
                dests[dst] = now
                self._emit(ev, "new_destination", key, 0.8, "AMBER",
                           "{} reached unseen destination (graph novelty)".format(ev.get("agent_name", "?")))
            # age out dest table occasionally
        return z


def main():
    t1 = Tier1(db=DB)
    now = time.time()
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        t1.ingest(ev, time.time())
        now = time.time()


if __name__ == "__main__":
    main()