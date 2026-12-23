#!/usr/bin/env python3
"""
corr.py — Windowed correlation stage (P3): turn a stream of anomalies into INCIDENTS.

Vendor reality-check (Palo Alto / CrowdStrike / Microsoft): the step that makes an
SOC product feel 'top-tier' is CORRELATE-BEFORE-NOTIFY — bundle the many alerts a
single attack generates into ONE incident with a count + max severity, instead of
flooding the queue with N near-identical alerts. A brute-force spray on sshd fires
the same novel_event/rate_spike per burst; without correlation that's N Wazuh
alerts (and N emails). This stage makes it one incident.

Design (lean, stdlib, CPU-free heavy lifting):
  - Agnostic to tier: it consumes ANY graded anomaly record (tier1/tier2 novelty,
    spikes, sequence anomalies, tier3-enriched) on stdin and emits grouped INCIDENT
    records on stdout.
  - Correlation keys on (entity, kind-country)/kind FAMILY: entity = the anomaly's
    agent_name (human, dashboard-renderable; the hashed key is carried in members),
    family = the coarse anomaly class (novel_event, rate_spike, sequence_anomaly, …).
    A novel event and a rate_spike from the same host in one window still group into
    one incident (they are usually the same attack's two tell-tale signs).
  - Window: any anomaly for the SAME key arriving within CORR_WINDOW_S of the incident
    start augments it; one that arrives after the window closes FLUSHES the outstanding
    incidents (newest first) and starts fresh. Also flush at CORR_MAX members so one
    endless spray can't grow an incident unbounded.
  - Emitted incident grades to the MAX of its members (RED beats AMBER) and carries a
    count + the member kinds/details, so the writer emits ONE Wazuh alert per burst.
  - To bound memory/time-window staleness, incidents are flushed lazily: any new event
    triggers a sweep that closes all incidents old enough — we never need a timer.

Env:
  CORR_WINDOW_S   correlation window in seconds (default 90)
  CORR_MAX        max members before an incident is force-flushed (default 50)
"""
import json
import os
import sys
import time

WINDOW_S = float(os.environ.get("CORR_WINDOW_S", "90"))
CORR_MAX = int(os.environ.get("CORR_MAX", "50"))
# Only form an INCIDENT when an attack actually bundles ≥2 related anomalies on a
# host (CORR_MIN_MEMBERS). A single anomaly is just one event, not an attack — without
# this floor, the correlation engine turned every lone AMBER novel_event/baseline_confirmed
# into a "corr:incident", flooding the dashboard with rhythmic "correlated 1 related
# anomalies" noise. RED members still always flush as an incident (a single severe signal is
# attack-worthy on its own), so real high-priority events are never lost.
CORR_MIN_MEMBERS = int(os.environ.get("CORR_MIN_MEMBERS", "2"))


def _family(kind) -> str:
    """Coarse anomaly class; unknown kinds keep their own id."""
    return (kind or "anomaly").strip()


def _attack_bucket(rec: dict) -> str:
    """Group anomalies into ONE incident per ATTACK, not per anomaly KIND. All the signals
    from a single intrusion on a host tend to share a MITRE tactic (a brute-force spray on
    sshd fires novel_event + rate_spike, both 'Credential Access'). Keying on
    (agent, tactic) bundles them into one incident, like Cortex's Causality ID / the
    Microsoft correlation graph. When no tactic is tagged, fall back to the raw kind so we
    never over-merge on an untagged transient."""
    tactic = rec.get("mitre_tactic")
    if tactic:
        return tactic
    return _family(rec.get("kind"))


class Correlator:
    def __init__(self, window=WINDOW_S, max_members=CORR_MAX, min_members=CORR_MIN_MEMBERS):
        self.window = window
        self.max_members = max_members
        self.min_members = min_members
        self.active = {}   # key -> {"start": t, "members": [rec...], "grade": "AMBER"|"RED"}

    def flush(self, key, now):
        inc = self.active.pop(key, None)
        if not inc:
            return
        members = inc["members"]
        first = members[0]
        tops = [m.get("grade", "AMBER") for m in members if m.get("grade") in ("RED", "AMBER")]
        has_red = "RED" in tops
        # A lone AMBER (below min_members, no RED) is ONE event, not an attack: emit each
        # anomaly as its own record (passthrough) instead of a fabricated "corr:incident".
        # This de-floods the dashboard of "correlated 1 related anomalies" noise without
        # losing the individual signal. True multi-signal attacks and anything RED still
        # become an incident.
        if not has_red and len(members) < self.min_members:
            for m in members:
                self._emit(m)
            return
        grade = "RED" if has_red else "AMBER"
        duration = round(now - inc["start"])
        for m in members:
            m.setdefault("ts", None)
        self._emit({
            "ts": first.get("ts") or time.time(),
            "tier": "corr",
            "grade": grade,
            "score": round(max((float(m.get("score") or 0) for m in members), default=0.0), 3),
            "kind": "incident",
            "key": key,
            "mitre_tactic": first.get("mitre_tactic"),
            "count": len(members),
            "detail": "correlated {} related anomalies in {:.0f}s on {}".format(
                len(members), duration, first.get("agent_name", "?")).rstrip(),
            "agent_name": first.get("agent_name", ""),
            "decoder_name": first.get("decoder_name", ""),
            "location_name": first.get("location_name", ""),
            "members": [
                {"kind": m.get("kind"), "grade": m.get("grade"),
                 "score": m.get("score"), "detail": (m.get("detail") or "")[:160],
                 "agent_name": m.get("agent_name"), "tier": m.get("tier")}
                for m in members
            ],
            # P4: the incident's exact feature shingles (for the verdict feedback loop).
            "_t0": first.get("_t0"),
        })

    def sweep(self, now):
        for key in [k for k, inc in self.active.items() if now - inc["start"] > self.window]:
            self.flush(key, now)

    def ingest(self, rec, now):
        if not isinstance(rec, dict):
            return
        # Only graded anomalies participate (writer expects graded records downstream).
        if rec.get("grade") not in ("RED", "AMBER"):
            self._passthrough(rec)
            return
        base = rec.get("agent_name", "") or rec.get("agent", "") or "?"
        key = "{}|{}".format(base, _attack_bucket(rec))
        # flush anything stale first so ordering stays causal
        self.sweep(now)
        if key not in self.active:
            self.active[key] = {"start": now, "members": [], "grade": "AMBER"}
        self.active[key]["members"].append(rec)
        if len(self.active[key]["members"]) >= self.max_members:
            self.flush(key, now)

    def drain(self, now):
        for key in list(self.active.keys()):
            self.flush(key, now)

    def _emit(self, rec):
        sys.stdout.write(json.dumps(rec) + "\n")
        sys.stdout.flush()

    def _passthrough(self, rec):
        sys.stdout.write(json.dumps(rec) + "\n")
        sys.stdout.flush()


def main():
    c = Correlator()
    now = time.time()
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            rec = json.loads(raw)
        except ValueError:
            continue
        c.ingest(rec, time.time())
        now = time.time()
    c.drain(time.time())


if __name__ == "__main__":
    main()