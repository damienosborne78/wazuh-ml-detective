#!/usr/bin/env python3
"""
tier2.py — Log-sequence anomaly detector (Tier 2).

Models normal EVENT SEQUENCES per agent and flags context anomalies — the class of
attack where each individual event looks benign but the ORDER is wrong (e.g.
credential re-use before priv-esc, or an unexpected tool call in a workflow).

This is a LIGHTWEIGHT n-gram sequence scorer, kept deliberately simple and CPU-fast
so it can run continuously on the sidecar. It is the "scaffold": the interface
(ingest(ev) -> score) is identical to what a transformer (LogLLaMA-style) would
implement, so we can later drop in a real sequence-transformer without changing
the pipeline. That swap is documented in the skill.

Design
  - Per-agent sliding-window (window=N) of hashed event types.
  - Count n-gram transition frequencies. Rare/never-seen transitions = anomaly.
  - Laplace-smoothed probability; MAP the negative log-likelihood into a 0..1 score.
  - Novel sequences are AMBER and age out once established (rare transitions
    become "learned normal" over time — avoids permanent false positives).
"""
import json
import math
import os
import sys
import time
from collections import defaultdict, deque

WINDOW = int(os.environ.get("T2_WINDOW", "4"))           # n-gram order
T2_SENSITIVITY = float(os.environ.get("T2_SENSITIVITY", "0.5"))
T2_AGE_SECS = float(os.environ.get("T2_AGE_SECS", "3600"))  # learn a sequence after stable


class NGram:
    """Laplace-smoothed n-gram model with a rare-transition anomaly score."""

    def __init__(self, order=WINDOW, sens=T2_SENSITIVITY):
        self.order = order
        self.sens = sens
        self.smooth = 1.0
        self.counts = defaultdict(int)      # full n-gram
        self.prefix = defaultdict(int)      # prefix of length order-1
        self.total = 0

    def learn(self, gram):
        self.counts[gram] += 1
        self.prefix[gram[:-1]] += 1
        self.total += 1

    def prob(self, gram):
        """P(last | prefix) with Laplace smoothing; 0 if prefix unseen."""
        p = self.prefix[gram[:-1]]
        if p == 0:
            return 0.0
        return (self.counts[gram] + self.smooth) / (p + self.smooth)

    def score(self, gram):
        """Neat 0..1 anomaly score: 1 - P, clamped; novel transitions max out."""
        return min(1.0, 1.0 - self.prob(gram))


class Tier2:
    def __init__(self, order=WINDOW, sens=T2_SENSITIVITY):
        self.order = order
        self.model = NGram(order, sens)
        self.windows = defaultdict(lambda: deque(maxlen=order))
        # sequence learning gate: remember first-appearance per agent so we don't
        # flag a sequence while it's still being established, then learn it.
        self.first_seen = {}
        self.stable = set()
        self.instances = defaultdict(int)

    def _gram(self, agent, ev):
        """Turn an event into (prefix-able) tokens; window tracked per agent."""
        return tuple(self.windows[agent])

    def ingest(self, ev, now):
        agent = ev.get("agent", "")
        tok = "{}|{}".format(ev.get("decoder", ""), ev.get("location", ""))
        win = self.windows[agent]
        if len(win) == self.order:
            gram = tuple(win)
            # learn-if-stable: after T2_AGE_SECS of seeing this exact sequence, absorb it
            if gram not in self.stable:
                age = now - self.first_seen.get(agent if agent else "##", now)
                self.instances[gram] += 1
                # A sequence becomes "learned normal" once it's been stable long enough.
                if self.instances[gram] >= self.order and age >= T2_AGE_SECS:
                    self.model.learn(gram)
                    self.stable.add(gram)
            # score against the LEARNED model (novel to the model = anomaly)
            score = self.model.score(gram)
            # Do NOT emit until the model has actually learned a baseline. With an
            # empty model every sequence scores p=0 (score 1.0) so the sidecar
            # would spam AMBER on first contact with normal traffic. Only flag a
            # sequence once there are learned transitions to compare against.
            if self.model.total > 0 and score > 0.9:  # strongly improbable sequence
                self._emit(ev, "sequence_anomaly", "{}|{}".format(agent, gram),
                           score, "AMBER", "unusual event sequence for {} on {} — order differs from established baseline".format(
                               ev.get("agent_name", agent), ev.get("location_name", "")))
        win.append(tok)

    def _emit(self, ev, kind, key, score, grade, detail):
        sys.stdout.write(json.dumps({
            "ts": ev.get("ts"), "tier": "t2", "grade": grade, "score": round(score, 3),
            "kind": kind, "key": key, "detail": detail,
            # P4: carry the exact normalized token shingles forward (train/serve consistency).
            "_t0": ev.get("t0_tokens"),
            # P3: carry MITRE tactic so corr groups the WHOLE attack into one incident.
            "mitre_tactic": ev.get("mitre_tactic"),
            # human display names (never a model; only for dashboard rendering)
            "agent_name": ev.get("agent_name", ""),
            "decoder_name": ev.get("decoder_name", ""),
            "location_name": ev.get("location_name", ""),
        }) + "\n")
        sys.stdout.flush()


def main():
    t2 = Tier2()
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
        t2.ingest(ev, time.time())


if __name__ == "__main__":
    main()