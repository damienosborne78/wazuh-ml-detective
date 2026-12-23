#!/usr/bin/env python3
"""
tier0.py — Distilled inline classifier + embedding feature store (Phase 4 of the harness).

The vendor feedback-loop pattern (Fortinet/Arcanna, SentinelOne, CrowdStrike agentic)
boils down to: learn from APPROVED outcomes so that later, SIMILAR cases are scored
inline and cheaply — the heavy/LLM analysis is deferred. This stage realises that
leanness without numpy/torch:

  - A pure-Python multinomial Naive Bayes is distilled from the `verdicts` table
    (approved analyst/LLM/tier3 outcomes: grade + the anomaly's hashed feature tokens).
    It runs INLINE on every normalized event, before the heavier tiers, and emits an
    `ml_prior` + an optional direct RED upgrade when the model is confident enough.
  - The "embedding feature store": each event's feature vector is a deterministic set
    of hashed token shingles (WORD / bigram / mitre / decoder / location), stored back
    into the `verdicts` table as the evidence that new verdicts sharpen. Similar future
    events reuse the learned posterior — no per-event remote call.

It is placed in PIPELINE_ORDER (normalize -> tier0 -> fanout -> ...) and is a
PASSTHROUGH for the rest of the stream: it forwards the event (with ml_prior added)
so fanout/tier1/tier2 and the writer stay unchanged. When the model has too few
samples (MinSamples), it just annotates a neutral prior and passes.

Env:
  SQLITE_DB          shared cache DB (default /data/cache/anomaly_cache.sqlite)
  ANOMALY_SALT       salt for hashing tokens (identifiers already hashed by normalize)
  T0_MIN_SAMPLES     verdicts required before ml_prior is trusted (default 10)
  T0_CONFIDENCE      posterior gap (test - best-other) to upgrade to RED (default 0.75)
  T0_SHINGLE         'word' (default) or 'bigram' tokenizer for the feature store
"""
import hashlib
import json
import math
import os
import sqlite3
import sys
import time
from collections import defaultdict

SALT = os.environ.get("ANOMALY_SALT", "changeme-salt").encode()
DB = os.environ.get("SQLITE_DB", "/data/cache/anomaly_cache.sqlite")
MIN_SAMPLES = int(os.environ.get("T0_MIN_SAMPLES", "10"))
CONFIDENCE = float(os.environ.get("T0_CONFIDENCE", "0.75"))
SHINGLE = os.environ.get("T0_SHINGLE", "word")
GRADES = ("RED", "AMBER", "GREEN")


def h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()[:24]


def _win(tok: str, order: int):
    tok = tok.strip().lower()
    toks = tok.split()
    if order == 1:
        return [t for t in toks if t]
    return ["#".join(toks[i:i + order]) for i in range(max(1, len(toks) - order + 1))]


def features(rec: dict) -> list:
    """Deterministic, hashed, PII-safe feature shingles for a normalized event or a verdict.

    Pulls only structured tokens (decoder/location/agent are already hashed by normalize;
    mitre fields are low-cardinality public labels). NO raw full_log text crosses here —
    we model the SHAPE, not the content.
    """
    f = []
    if SHINGLE == "bigram":
        f += _win(rec.get("decoder", ""), 2)
        f += _win(rec.get("location", ""), 2)
    else:
        f += _win(rec.get("decoder", ""), 1)
        f += _win(rec.get("location", ""), 1)
    f.append("a:" + str(rec.get("agent", "")))
    if rec.get("mitre_tactic"):
        f.append("mitre:" + str(rec["mitre_tactic"]).replace(" ", "_"))
    if rec.get("mitre_technique"):
        f.append("tech:" + str(rec["mitre_technique"]).replace(" ", "_"))
    if rec.get("kind"):
        f.append("kind:" + str(rec["kind"]).replace(" ", "_"))
    return [h(x) for x in f if x]


class EmbedFeatureStore:
    """Persisted (hash -> token-shingle) feature vectors for the distilled classifier
    and as a raw 'embedding' store usable for similarity / coverage reporting."""

    def __init__(self, db):
        self.conn = sqlite3.connect(db)
        try:
            self.conn.execute("PRAGMA busy_timeout=5000")
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS feats(h TEXT PRIMARY KEY, tokens TEXT, updated INTEGER)"
            )
            self.conn.commit()
        except Exception:
            pass

    def put(self, key, tokens, now):
        try:
            self.conn.execute(
                "INSERT INTO feats(h, tokens, updated) VALUES(?,?,?) "
                "ON CONFLICT(h) DO UPDATE SET tokens=excluded.tokens, updated=excluded.updated",
                (key, json.dumps(tokens), int(now)))
            self.conn.commit()
        except Exception:
            pass


class NB:
    """Multinomial Naive Bayes over discrete hashed features, stdlib-only."""

    def __init__(self):
        self.cls = {}            # grade -> {"n": int, "tok": Counter-shape dict}
        self.vocab = set()

    def fit(self, rows):
        """rows: list of (grade:str, tokens:list[str]). Builds class priors + P(tok|grade)."""
        self.cls = {}
        self.vocab = set()
        per_class = defaultdict(int)
        for grade, toks in rows:
            grade = grade if grade in GRADES else "AMBER"
            per_class[grade] += 1
            c = self.cls.setdefault(grade, {"n": 0, "tok": defaultdict(int)})
            c["n"] += 1
            for t in toks:
                c["tok"][t] += 1
                self.vocab.add(t)
        total = sum(per_class.values()) or 1
        # smooth vocab size for Laplace
        v = len(self.vocab) or 1
        for grade, c in self.cls.items():
            self.cls[grade]["prior"] = c["n"] / total
            # precompute log probs to keep predict() cheap
            z = sum(c["tok"].values()) + v
            logp = {t: math.log((c["tok"].get(t, 0) + 1.0) / z) for t in self.vocab}
            c["logp"] = logp
        self.vocab_size = v
        return len(self.cls)

    def predict(self, tokens):
        """Return (grade, posterior_confidence) for a token set, or (None, 0) if untrained."""
        if not self.cls:
            return None, 0.0
        best, best_v = None, -1e18
        second = -1e18
        for grade, c in self.cls.items():
            lp = math.log(c["prior"])
            for t in tokens:
                lp += c["logp"].get(t, math.log(1.0 / (c["n"] + 1)))
            lp2 = lp + math.log(len(tokens) + 1)
            if lp2 > best_v:
                best_v, best, second = lp2, grade, best_v
            elif lp2 > second:
                second = lp2
        return best, 1.0 / (1.0 + math.exp(-(best_v - second)))


def load_verdict_rows(db):
    """Read the verdicts table -> list of (grade, tokens). Best-effort; rows are
    written by the writer/corr stage each time an approved anomaly is logged."""
    rows = []
    try:
        c = sqlite3.connect(db)
        for vkey, grade, score, kind, source, created, tokens in c.execute(
                "SELECT vkey, grade, score, kind, source, created_at, tokens FROM verdicts"):
            # prefer the stored EXACT shingles (train/serve consistency); fall back to
            # rebuilding from the hashed key when tokens are absent (older rows).
            toks = []
            if isinstance(tokens, str) and tokens:
                try:
                    toks = json.loads(tokens)
                except ValueError:
                    toks = []
            if not toks:
                parts = (vkey or "").split("|")
                toks = [h(p) for p in parts if p]
            rows.append((grade or "AMBER", toks))
        c.close()
    except Exception:
        pass
    return rows


def main():
    nb = NB()
    store = EmbedFeatureStore(DB)
    fit_shift = 0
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
        now = time.time()
        # re-distil when the verdict table changed materially (cheap, every pass serial)
        rows = load_verdict_rows(DB)
        if len(rows) != fit_shift or nb.cls is None or not nb.cls:
            fit_shift = len(rows)
            nb.fit(rows)
        # prefer the EXACT shingles normalize already emitted (no recompute drift);
        # fall back to a local recompute when they're absent (standalone/test runs).
        toks = ev.get("t0_tokens") or features(ev)
        if toks:
            store.put(ev.get("event_key") or h(json.dumps(ev.get("decoder")) + ev.get("location", "")), toks, now)
        grade, conf = nb.predict(toks)
        # annotate a prior; upgrade to RED only when super-confident AND trained
        if grade and len(rows) >= MIN_SAMPLES:
            ev["ml_prior"] = grade
            ev["ml_prior_conf"] = round(conf, 3)
            if grade == "RED" and conf >= CONFIDENCE and ev.get("ml_grade", ev.get("grade", "AMBER")) != "RED":
                ev["grade"] = "RED"
                ev["ml_boost"] = "distilled-red"
                ev.setdefault("detail", "")
                ev["detail"] = (ev["detail"] + " [distilled RED prior via Tier-0 feedback]").strip()
        else:
            ev.setdefault("ml_prior", "AMBER")
            ev["ml_prior_conf"] = 0.0
        sys.stdout.write(json.dumps(ev) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()