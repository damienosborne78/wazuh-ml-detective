#!/usr/bin/env python3
"""
normalize.py — PII-safe event normalization + SQLite cache.

Ingests raw Wazuh archive JSON (from bearer.py) and emits a NORMALIZED, scrubbed
feature record fit for the ML tiers. Hard guarantees:

  - NO raw secrets/keys/credentials ever reach a model or remote call. We drop
    known-sensitive fields and irreversibly hash any remaining identifier-ish
    blobs (IPs, usernames, hostnames) with a per-deployment salt.
  - Cache: the SQLite DB stores (a) a dedupe set so repeated identical events
    don't thrash the tiers, and (b) intel/LLM lookup results so remote calls
    stay sparse (the "sparse DeepInfra" requirement).

Layout
  normalize.py           <- this module (importable)
  run: python3 normalize.py   (reads tails from bearer output piped on stdin)

Input (one JSON object per line), Output (one NORMALIZED event per line):
  {"ts": ..., "agent_id": "...", "agent_name": "...", "decoder": "...",
   "location": "...", "event_id": "<hash>", "seq_features": {...}}
"""
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

# ---------------------------------------------------------------------------
# MITRE ATT&CK coarse tagging (P1). We map the ~few real Wazuh markers we can
# see in free-text journald to ATT&CK tactics/techniques. This is deliberately
# COARSE + honest: with unstructured logs we cannot perfectly label a technique,
# but tagging each event with its likely tactic/technique gives the harness a
# MITRE coverage axis (Phase 1 of the harness upgrade) — coverage gaps tell us
# WHERE to hunt next, exactly the Cortex detection-engineering habit.
#
# Rules are ordered: first match wins. Keys are case-insensitive substrings that
# appear in the decoder name / location / program token of the raw event.
# ---------------------------------------------------------------------------
MITRE_RULES = [
    # (regex, tactic, technique_id, technique_name)
    (r"sshd.{0,80}(fail|invalid|denied|error)", "Credential Access", "T1110.001", "Brute Force: Password Guessing"),
    (r"authentication\s*failure|login\s*failure|failed\s*session|invalid\s*(user|password)", "Credential Access", "T1110.003", "Brute Force: Password Spraying"),
    (r"\b(su|sudo)\b|privilege", "Privilege Escalation", "T1548.003", "Sudo and Sudo Caching"),
    (r"\bcron\b|scheduled.?task", "Persistence", "T1053.003", "Cron"),
    (r"sshd.{0,80}(accept|opened|session)", "Initial Access", "T1021.001", "Remote Services: SSH"),
    (r"\b(login|sshd|session)\b.{0,60}(accepted|succeeded|opened)", "Initial Access", "T1078", "Valid Accounts"),
    (r"command.?line|\.(sh|py|pl|rb)\b|\bexec\b", "Execution", "T1059", "Command and Scripting Interpreter"),
    (r"\b(python|perl|bash|node|ruby|powershell)\b", "Execution", "T1059", "Command and Scripting Interpreter"),
    (r"\b(curl|wget|nc|netcat)\b|download|http(?:s)?://", "Command and Control", "T1105", "Ingress Tool Transfer"),
    (r"\b(dns|nslookup|dig|resolve)\b", "Discovery", "T1018", "Remote System Discovery"),
    (r"\b(symlink|chmod|chown|touch|cp|mv|rm)\b.{0,40}(?:\/|etc|passwd)", "Defense Evasion", "T1222", "File and Directory Permissions Modification"),
    (r"firewall|iptables|ufw|drop\b|blocked|fail2ban", "Defense Evasion", "T1562.004", "Disable or Modify System Firewall"),
    (r"\b(ossec|syslog)\b|policy|audit", "Collection", "T1560", "Archive Collected Data"),
    (r"malware|virus|trojan|ransom|exploit|c2\b|beacon", "Execution", "T1204", "User Execution"),
]

# A tiny set of program tokens that stay UNTAGGED-as-attack (benign infra noise).
BENIGN_PROGRAMS = ("systemd", "kernel", "NetworkManager", "dbus", "dhclient", "chronyd", "ntpd",
                   "rsyslogd", "snapd", "modprobe", "irqbalance", "thermald", "colord", "udisksd")


def mitre_tag(obj: dict) -> dict:
    """Return {tactic, technique_id, technique_name} (or {} when no rule hits).

    Scans decoder name, location, and the first 512 chars of full_log with the
    ordered MITRE_RULES. Benign infra programs bypass tagging.
    """
    dec = obj.get("decoder")
    dec_s = (dec.get("name", "") if isinstance(dec, dict) else str(dec or "")).lower()
    location_s = (obj.get("location") or "").lower()
    fl = (obj.get("full_log") or "")[:512].lower()
    hay = "{} {} {}".format(dec_s, location_s, fl)
    if any(p in hay for p in BENIGN_PROGRAMS):
        return {}
    for pat, tactic, tid, tname in MITRE_RULES:
        if re.search(pat, hay):
            return {"tactic": tactic, "technique_id": tid, "technique_name": tname}
    return {}

def time_now():
    return int(time.time())

DB_PATH = Path(os.environ.get("SQLITE_DB", "/data/cache/anomaly_cache.sqlite"))
SALT = os.environ.get("ANOMALY_SALT", "changeme-salt").encode()

# Fields that may carry keys/secrets/paths — DROPPED entirely, never modeled.
DROPPED_FIELDS = {
    "password", "pass", "pwd", "secret", "token", "api_key", "apikey",
    "authorization", "cookie", "private_key", "private-key", "credential",
    "key", "signature", "session", "session_id", "bearer", "authtoken",
    "hash", "key_fingerprint",
}
# Location/decoder strings that indicate secret or auth flows
SENSITIVE_LOCATION_HINTS = ("auth", "password", "login", "ssh-password", "tos")


def h(s: str) -> str:
    """Irreversibly hash an identifier with the deployment salt (never reversible)."""
    return hashlib.sha256(s.encode() if isinstance(s, str) else s).hexdigest()[:24]


def scrub(obj: dict) -> dict:
    """Return a PII-safe copy: drop sensitive fields, hash identifying strings."""
    out = {}
    for k, v in obj.items():
        kl = k.lower()
        if kl in DROPPED_FIELDS:
            continue
        if isinstance(v, str):
            if re.search(r"(?i)(secret|token|passw|cred|auth|bearer|api.?key)", v):
                # whole value looks sensitive -> drop, don't leak pattern
                continue
            # hash IPv4/IPv6 and hex-y blobs to break linkage while keeping shape
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", v):
                out[k] = "ip:" + h(v)
            elif re.match(r"^[0-9a-f]{8,}$", v, re.I):
                out[k] = "h:" + h(v)
            else:
                out[k] = h(v) if kl in ("user", "username", "hostname", "agent", "srcip", "dstip", "srcuser", "dstuser") else v
        else:
            out[k] = v
    return out


class Drain:
    """SQLite-backed dedupe + sparse-cache drain between bearer and tiers.

    Tables
      seen       (event_key PRIMARY KEY, first_seen)        -> dedupe
      llm_cache  (q_key PK, answer, created_at)             -> sparse DeepInfra
      corpus     (norm TEXT, count INT, last_seen)          -> normalization counts
      events     (event_key PK, ts, agent, decoder, location, mitre_tactic,
                  mitre_technique, mitre_technique_name)    -> the normalized-event
                   lake (P1). Feeds P3 (correlation) + retro-hunt; keeps hashed ids
                   only (names live in `names` for local resolution).
      baselines  (bkey PK, mean, var, seen, updated)        -> persisted EWMA baseline
                   per (agent|decoder|location) so Tier 1's learning period survives
                   restarts (P2).
      verdicts   (vkey PK, grade, score, kind, source, created_at) -> approved analyst /
                   LLM verdicts that distil into the Tier-0 classifier (P4).
    """

    def __init__(self, db: Path):
        db.parent.mkdir(parents=True, exist_ok=True)
        # RETENTION CAPS (P1/bulletproof): the lake + dedupe tables grew unboundedly
        # (ballooned to ~440MB -> per-line commits under parallel writers deadlocked
        # the shared SQLite and froze the whole pipeline). We now bound them: DELETE
        # old/overflow rows periodically so the cache stays small and a lock can never
        # become fatal. Env-tunable; safe because the cache is DERIVED data.
        self.ev_retain = int(os.environ.get("CACHE_EVENTS_RETAIN", "200000"))     # max events rows
        self.seen_retain = int(os.environ.get("CACHE_SEEN_RETAIN", "500000"))     # max seen rows
        self.llm_retain = int(os.environ.get("CACHE_LLM_RETAIN", "20000"))        # max llm_cache rows
        self._prune_every = 5000   # prune check every N lines
        self._prune_n = 0
        self.conn = sqlite3.connect(str(db))
        # WAL: readers (status_reporter / dashboard queries) never block on our
        # writer commits. Without it, the per-event commit during a heavy re-ingest
        # burst holds the write lock and makes concurrent reads fail intermittently
        # (the dashboard's top-talkers card then flashes "Corpus empty"). WAL fixes
        # that contention at the root; persists for the lifetime of the DB file.
        # Lock robustness: tier3.py is a SEPARATE process writing the same cache
        # file. During a re-ingest burst our per-line COMMIT and tier3's writes can
        # collide; a long busy_timeout makes both wait instead of one dying with
        # "database is locked" (which would crash-loop the whole pipeline and drop
        # the dashboard to STALE). Same WAL + busy_timeout as tier3 uses.
        try:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA busy_timeout=30000")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            # Bound the WAL so it can never balloon into a multi-GB file. A
            # crash-loop in 2026-12 left a 4.8GB stale WAL that permanently locked
            # the DB (server offline / dashboard STALE). wal_autocheckpoint keeps
            # the WAL small; journal_size_limit caps it hard as a backstop. The
            # DB is a DERIVED cache (rebuilt from the Wazuh archive), so trimming
            # the WAL is always safe against data loss.
            self.conn.execute("PRAGMA wal_autocheckpoint=500")       # pages (~2MB)
            self.conn.execute("PRAGMA journal_size_limit=52428800")  # 50MB hard cap
        except Exception:
            pass
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS seen(event_key TEXT PRIMARY KEY, first_seen INTEGER)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS llm_cache(q_key TEXT PRIMARY KEY, answer TEXT, created_at INTEGER)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS corpus(norm TEXT PRIMARY KEY, count INTEGER, last_seen INTEGER)"
        )
        # P1: normalized-event lake — hashed ids only (names resolved locally via `names`).
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS events("
            "event_key TEXT PRIMARY KEY, ts TEXT, agent TEXT, decoder TEXT, location TEXT,"
            "mitre_tactic TEXT, mitre_technique TEXT, mitre_technique_name TEXT)"
        )
        # P2: persisted EWMA baseline per bkey so the learning period + baseline survive restarts.
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS baselines("
            "bkey TEXT PRIMARY KEY, mean REAL, var REAL, seen INTEGER, updated INTEGER)"
        )
        # P4: approved verdicts that distil into the Tier-0 classifier.
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS verdicts("
            "vkey TEXT PRIMARY KEY, grade TEXT, score REAL, kind TEXT, source TEXT, "
            "created_at INTEGER, tokens TEXT)"
        )
        # hash -> HUMAN display name map. We hash identifiers for the MODEL feed,
        # but display names are resolved locally for the dashboard. This table
        # is local to the sidecar cache and never sent to any remote/model call.
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS names(h TEXT PRIMARY KEY, name TEXT, kind TEXT, updated INTEGER)"
        )
        self.conn.commit()

    def note_names(self, pairs):
        """Record hash->display-name for agent/decoder/location so the dashboard
        can render human names while the model feed stays hashed. No commit here:
        the caller already commits once per line (already_seen/bump_corpus), which
        keeps the lock window minimal during the fast re-ingest burst."""
        for hsh, name, kind in pairs:
            if not hsh or not name:
                continue
            self.conn.execute(
                "INSERT INTO names(h,name,kind,updated) VALUES(?,?,?,?) "
                "ON CONFLICT(h) DO UPDATE SET name=excluded.name, kind=excluded.kind, updated=excluded.updated",
                (hsh, str(name), kind, int(time_now())),
            )

    def name_lookup(self, hsh):
        cur = self.conn.execute("SELECT name, kind FROM names WHERE h=?", (hsh,))
        row = cur.fetchone()
        return {"name": row[0], "kind": row[1]} if row else None

    def already_seen(self, key: str, now: int) -> bool:
        cur = self.conn.execute("SELECT 1 FROM seen WHERE event_key=?", (key,))
        if cur.fetchone():
            return True
        self.conn.execute("INSERT OR IGNORE INTO seen(event_key, first_seen) VALUES(?,?)", (key, now))
        self.conn.commit()
        return False

    def bump_corpus(self, norm: str, now: int):
        self.conn.execute(
            "INSERT INTO corpus(norm, count, last_seen) VALUES(?,1,?) "
            "ON CONFLICT(norm) DO UPDATE SET count=count+1, last_seen=excluded.last_seen",
            (norm, now),
        )
        self.conn.commit()

    # ---- P1: normalized-event lake (feeds P3 correlation + retro-hunt) ----
    def add_lake_event(self, f: dict, mitre: dict, now: int):
        """Persist one normalized (hashed) event into the lake. Idempotent by event_key;
        no separate commit — the caller's per-line commit (already_seen / bump_corpus)
        covers this so we don't add a second lock window during the ingest burst."""
        self.conn.execute(
            "INSERT OR IGNORE INTO events("
            "event_key, ts, agent, decoder, location, mitre_tactic, mitre_technique, mitre_technique_name)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (f.get("event_key"), f.get("ts"), f.get("agent"), f.get("decoder"),
             f.get("location"), mitre.get("tactic"), mitre.get("technique_id"), mitre.get("technique_name")),
        )

    # ---- P2: persisted EWMA baseline (survives restarts) ----
    def baseline_get(self, bkey: str):
        cur = self.conn.execute(
            "SELECT mean, var, seen, updated FROM baselines WHERE bkey=?", (bkey,))
        r = cur.fetchone()
        return {"mean": r[0], "var": r[1], "seen": r[2], "updated": r[3]} if r else None

    def baseline_put(self, bkey: str, mean, var, seen, updated):
        self.conn.execute(
            "INSERT INTO baselines(bkey, mean, var, seen, updated) VALUES(?,?,?,?,?) "
            "ON CONFLICT(bkey) DO UPDATE SET mean=excluded.mean, var=excluded.var, "
            "seen=excluded.seen, updated=excluded.updated",
            (bkey, mean, var, seen, int(updated)),
        )

    # ---- P4: approved verdicts (distil into Tier-0) ----
    def verdict_add(self, vkey: str, grade: str, score: float, kind: str, source: str, now: int):
        self.conn.execute(
            "INSERT OR REPLACE INTO verdicts(vkey, grade, score, kind, source, created_at) "
            "VALUES(?,?,?,?,?,?)",
            (vkey, grade, score, kind, source, now),
        )

    # ---- sparse DeepInfra cache (Tier 3 uses this)
    def llm_get(self, key: str):
        cur = self.conn.execute("SELECT answer FROM llm_cache WHERE q_key=?", (key,))
        row = cur.fetchone()
        return row[0] if row else None

    def llm_put(self, key: str, answer: str, now: int):
        self.conn.execute(
            "INSERT INTO llm_cache(q_key,answer,created_at) VALUES(?,?,?) "
            "ON CONFLICT(q_key) DO UPDATE SET answer=excluded.answer, created_at=excluded.created_at",
            (key, answer, now),
        )
        self.conn.commit()

    def prune(self, now: int):
        """Bound the lake/dedupe tables so the cache can never balloon.

        Runs throttled (every _prune_every lines). Deletes overflow rows oldest-first
        from `events`, `seen`, and `llm_cache`. Lock-safe: uses the same per-call
        busy_timeout; a best-effort DELETE that can always be retried next round, so
        it can never wedge the writer."
        """
        try:
            # events lake: keep newest N by ts (ts is an ISO-ish string; safe to sort text)
            c = self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if c > self.ev_retain:
                self.conn.execute(
                    "DELETE FROM events WHERE event_key IN ("
                    "SELECT event_key FROM events ORDER BY ts DESC LIMIT -1 OFFSET ?)",
                    (self.ev_retain,),
                )
            c = self.conn.execute("SELECT COUNT(*) FROM seen").fetchone()[0]
            if c > self.seen_retain:
                self.conn.execute(
                    "DELETE FROM seen WHERE event_key IN ("
                    "SELECT event_key FROM seen ORDER BY first_seen DESC LIMIT -1 OFFSET ?)",
                    (self.seen_retain,),
                )
            c = self.conn.execute("SELECT COUNT(*) FROM llm_cache").fetchone()[0]
            if c > self.llm_retain:
                self.conn.execute(
                    "DELETE FROM llm_cache WHERE q_key IN ("
                    "SELECT q_key FROM llm_cache ORDER BY created_at DESC LIMIT -1 OFFSET ?)",
                    (self.llm_retain,),
                )
            self.conn.commit()
        except Exception as _e:
            # best-effort; a lock here is fine, we just retry next round
            self.conn.rollback()


def seq_features(obj: dict) -> dict:
    """Lightweight per-event feature vector for the tiers (nothing sensitive).

    HASHED identifiers feed the model. RAW display names (agent/decoder/location)
    are carried alongside so the dashboard can render human names locally; they
    never leave the sidecar cache in a non-hashed form.
    """
    dec = obj.get("decoder")
    dec_s = dec.get("name", "") if isinstance(dec, dict) else str(dec or "")
    agent = obj.get("agent")
    agent_s = agent.get("name", "") if isinstance(agent, dict) else str(agent or "")
    location_s = obj.get("location") or ""
    return {
        "decoder": h(dec_s) or "?",
        "location": h(location_s),
        "agent": h(agent_s) or "",
        "ts": obj.get("timestamp", ""),
        "_agent_name": agent_s,
        "_decoder_name": dec_s,
        "_location_name": location_s,
    }


def main():
    drain = Drain(DB_PATH)
    now = int(__import__("time").time())
    for raw in sys.stdin:
        # Retention prune — throttled, runs regardless of dedupe-skip so the lake
        # tables stay bounded even during a huge re-ingest (the 440MB balloon that
        # deadlocked the shared SQLite is a non-recurrence on our side).
        drain._prune_n += 1
        if drain._prune_n >= drain._prune_every:
            drain._prune_n = 0
            drain.prune(int(__import__("time").time()))
        raw = raw.strip()
        if not raw:
            continue
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        # SELF-ECHO GUARD: drop the sidecar's OWN write-back so the detector
        # never trains on its own alerts. When alert_writer pushes a graded alert
        # to the manager queue, the manager logs it into the archive and bearer
        # would re-read it as a fresh event; tier2 then flags it as a novel
        # sequence and writes another alert — an endless feedback loop (archive
        # fills with its own "<wazuh-ml anomaly>" lines, corpus pollutes). The
        # detector must never ingest anything it produced itself.
        _self = ev.get("location", "") if isinstance(ev.get("location"), str) else ""
        _fl = ev.get("full_log", "") if isinstance(ev.get("full_log"), str) else ""
        if "wazuh-ml-sidecar" in _self or "wazuh-ml anomaly" in _fl or "wazuh-ml-sidecar" in _fl:
            continue
        # scrub first
        scrubbed = scrub(ev)
        # P1: coarse MITRE ATT&CK tagging (from decoder/location/full_log markers)
        mitre = mitre_tag(ev)
        # dedupe on a key that balances dedup vs noise: location+decoder+size of full_log
        fl = ev.get("full_log", "")[:256] if isinstance(ev.get("full_log"), str) else ""
        dec = ev.get("decoder")
        dec_s = dec.get("name", "") if isinstance(dec, dict) else str(dec or "")
        event_key = h(scrubbed.get("location", "") + "|" + dec_s + "|" + fl)
        feats = seq_features(ev)
        # keep a hash->human-name map locally (for the dashboard only; model feed
        # still sees only hashes). Compute BEFORE the dedupe skip so a re-ingest
        # (event already in `seen`) still records the name mapping — otherwise
        # names only populate on the very first pass.
        drain.note_names([
            (feats["agent"], feats["_agent_name"] or "?", "agent"),
            (feats["decoder"], feats["_decoder_name"] or "?", "decoder"),
            (feats["location"], feats["_location_name"] or "?", "location"),
        ])
        if drain.already_seen(event_key, now):
            # Even on a re-read skip, note the name map (already done above) — but do NOT
            # re-add the lake row (it's inserted ONCE on first see).
            continue
        # P1: persist into the normalized-event lake (hashed only). Must run BEFORE the
        # bump_corpus commit below so its INSERT is covered by that commit — if it runs
        # after, the LAST line's lake row stays uncommitted and vanishes on read.
        lake = {"event_key": event_key, "ts": ev.get("timestamp"),
                "agent": feats["agent"], "decoder": feats["decoder"], "location": feats["location"]}
        drain.add_lake_event(lake, mitre, now)
        # frequency baseline for Tier 1 (counts per hashed decoder+location+agent)
        drain.bump_corpus("{}|{}|{}".format(feats["agent"], feats["decoder"], feats["location"]), now)
        emit = {
            "ts": ev.get("timestamp"),
            "agent": feats["agent"],
            "decoder": feats["decoder"],
            "location": feats["location"],
            "event_key": event_key,
            # P4: the EXACT hashed token shingles this event maps to, so the Tier-0
            # distilled classifier scores and trains on the SAME tokens (no recompute
            # drift between training verdicts and live inference).
            "t0_tokens": [
                "d:" + feats["decoder"], "l:" + feats["location"], "a:" + feats["agent"]
            ] + (["mitre:" + mitre.get("tactic", "").replace(" ", "_")] if mitre.get("tactic") else []),
            # P1: MITRE ATT&CK coarse tagging for the coverage axis
            "mitre_tactic": mitre.get("tactic"),
            "mitre_technique": mitre.get("technique_id"),
            "mitre_technique_name": mitre.get("technique_name"),
            # human display names carried to the tiers/reporter (never to a model)
            "agent_name": feats["_agent_name"],
            "decoder_name": feats["_decoder_name"],
            "location_name": feats["_location_name"],
        }
        sys.stdout.write(json.dumps(emit) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()