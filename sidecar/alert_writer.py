#!/usr/bin/env python3
"""
alert_writer.py — Graded-alert write-back shim (the ONLY outbound to the manager).

Converts normalized anomaly/triage verdicts into a Wazuh queue-socket message
("1:<json>\0") and writes it to the manager's analysisd queue socket, so the alert
enters Wazuh as DATA (not code) and can be picked up by a decoder + custom rule +
optional active response. Strictly: it never runs commands, only submits events.

Severity grading (RED = worst): RED -> level 10 (emails), AMBER -> level 7 (alert,
no email at threshold 10), GREEN -> level 3 (benign/informational, NOT forwarded).

Because the sidecar lives on the same compose network as wazuh.manager, it writes
to the manager container's remoted/analysisd socket path if reachable; otherwise it
falls back to logging locally (no error). In this compose deployment the socket is
inside the manager container (/var/ossec/queue/sockets/queue); to make the sidecar
reach it we mount that socket read+write OR rely on the manager exposing the events
path. See the compose wiring in the build docs.

Env:
  QUEUE_SOCKET  path to the Wazuh queue socket (default /var/ossec/queue/sockets/queue)
  ALSO_LOG      "1" to additionally log every accepted alert to a local file
"""
import json
import os
import socket
import sqlite3
import sys

QUEUE_SOCKET = os.environ.get("QUEUE_SOCKET", "/var/ossec/queue/sockets/queue")
ALSO_LOG = os.environ.get("ALSO_LOG", "0") == "1"
DB = os.environ.get("SQLITE_DB", "/data/cache/anomaly_cache.sqlite")
AR_STATE_FILE = os.environ.get("AR_STATE_FILE", "/data/cache/ar_armed.json")
AR_BLOCKS_FILE = os.environ.get("AR_BLOCKS_FILE", "/data/cache/ar_blocks.ndjson")
# WRITE_BACK gate: default OFF. While the sidecar is still building its baseline
# (first pass over the raw archive), writing every novel sequence to the manager
# floods it (each write echoes back into the archive as a malformed "unknown
# problem" line and re-enters the feed). Keep it OFF until a real baseline is
# trained, then set WRITE_BACK=1 to arm it. When OFF we always log locally.
WRITE_BACK = os.environ.get("WRITE_BACK", "0") == "1"


def _log_local(rec: dict) -> None:
    """Append a graded rec to the local alert journal (drives the dashboard)."""
    try:
        with open("/data/logged_alerts.ndjson", "a") as fh:
            fh.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def _record_verdict(rec: dict, tokens=None) -> None:
    """P4 feedback loop: every APPROVED anomaly is a labeled training example for the
    Tier-0 distilled classifier. We store the EXACT token shingles the classifier scored
    (so train/serve stay consistent), plus the hashed key + grade + kind — no raw PII.
    Keyed deterministically so re-alerts update the label instead of accumulating
    duplicates. Best-effort — a DB failure must never break the writer."""
    try:
        key = (rec.get("key") or rec.get("agent_name") or "?") + "|" + (rec.get("kind") or "")
        tok = tokens or rec.get("_t0")
        tr = json.dumps(tok) if isinstance(tok, (list, tuple)) else ""
        c = sqlite3.connect(DB)
        c.execute(
            "CREATE TABLE IF NOT EXISTS verdicts("
            "vkey TEXT PRIMARY KEY, grade TEXT, score REAL, kind TEXT, source TEXT, "
            "created_at INTEGER, tokens TEXT)")
        # tolerate older DBs that were created before the tokens column existed
        try:
            c.execute("ALTER TABLE verdicts ADD COLUMN tokens TEXT")
        except Exception:
            pass
        c.execute(
            "INSERT INTO verdicts(vkey, grade, score, kind, source, created_at, tokens) "
            "VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(vkey) DO UPDATE SET grade=excluded.grade, score=excluded.score, "
            "tokens=excluded.tokens, created_at=excluded.created_at",
            (key, rec.get("grade"), float(rec.get("score") or 0.0), rec.get("kind"), "corr",
             int(time_now()), tr))
        c.commit()
        c.close()
    except Exception:
        pass


def time_now():
    import time
    return int(time.time())


def ar_armed() -> bool:
    """Read the Active Response Protection armed state persisted by status_reporter.

    FAIL-CLOSED: any error, missing file, or JSON problem returns False, so a RED alert is
    never forwarded to the manager unless the dashboard has explicitly armed the toggle
    (which itself required the master password). This is the true safety gate — without
    it, WRITE_BACK alone would forward every RED block unconditionally."""
    try:
        import json as _json
        with open(AR_STATE_FILE) as fh:
            return bool(_json.load(fh).get("armed"))
    except Exception:
        return False


def _log_block(rec: dict, action: str) -> None:
    """Append an active-response block event to a small ndjson ledger the dashboard can
    count (a manager-side reaction, e.g. firewall-drop of the source, was triggered for a
    RED alert). Best-effort; never breaks the writer."""
    try:
        with open(AR_BLOCKS_FILE, "a") as fh:
            fh.write(json.dumps({
                "ts": time_now(),
                "grade": rec.get("grade"),
                "kind": rec.get("kind"),
                "agent": rec.get("agent_name", ""),
                "key": rec.get("key", ""),
                "action": action,
            }) + "\n")
    except OSError:
        pass


def submit(rec: dict) -> bool:
    """Write one graded rec as a Wazuh analysisd JSON message. Returns True if sent."""
    # Active Response Protection gate: a RED (block-capable) alert reaches the manager ONLY
    # when the dashboard toggle is armed (master-password verified). Fail-closed — if the AR
    # state file is missing/unreadable we assume NOT armed. AMBER/GREEN never block regardless.
    if rec.get("grade") == "RED" and not ar_armed():
        _log_block(rec, "held_unarmed")
        return False
    # Analysisd local-queue protocol (canonical, see virustotal.py):
    #   "1:<location>:<json>\n" where "1" is the message type and the token right
    #   after "1:" becomes the predecoder/location. No null terminator needed.
    # We set location to "wazuh-ml-sidecar" so our custom decoder rule matches.
    event_json = json.dumps(
            {
                "location": "wazuh-ml-sidecar",
                "agent": {},
                "manager": {},
                "full_log": "<wazuh-ml anomaly> {}".format(rec.get("detail", "")),
                "rule": {
                    "id": 100009,  # custom alert id the decoder/rule expects
                    # RED = highest danger -> level 10 (emails at threshold 10);
                    # AMBER = medium -> level 7 (alert, no email at threshold 10);
                    # GREEN = benign/low -> level 3 (informational).
                    "level": 10 if rec.get("grade") == "RED" else 7 if rec.get("grade") == "AMBER" else 3,
                    "description": "Wazuh ML sidecar: {}".format(rec.get("kind", "anomaly")),
                },
                "data": {
                    "ml_tier": rec.get("tier"),
                    "ml_grade": rec.get("grade"),
                    "ml_kind": rec.get("kind"),
                    "ml_score": rec.get("score"),
                    "ml_key": rec.get("key"),
                    "ml_detail": rec.get("detail", ""),
                    "ml_triage": rec.get("triage", ""),
                    # which Wazuh agent this anomaly is about — lets an on-host active
                    # response (ml-contain, location=all + hostname self-filter) act only
                    # on the affected host. This is the ONLY agent identity the sidecar
                    # has; the alert's 'agent' field stays {} because the sidecar
                    # synthesizes the event itself. See Option B build.
                    "ml_agent": rec.get("agent_name", ""),
                },
            }
        )
    line = "1:wazuh-ml-sidecar:" + event_json
    # ALSO_LOG drives the dashboard severity ladder via logged_alerts.ndjson.
    # Log locally regardless of write-back so a RED/AMBER shows on the dashboard
    # even when it was successfully emailed to Wazuh (not just on failure).
    if ALSO_LOG:
        _log_local(rec)
    if not WRITE_BACK:
        # Gate OFF: never touch the manager; record locally only.
        return False
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.connect(QUEUE_SOCKET)
        s.send(line.encode())
        s.close()
        return True
    except OSError:
        # Manager socket not reachable from sidecar namespace -> logged locally above.
        return False


def main():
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
        grade = rec.get("grade")
        if grade == "GREEN":
            # GREEN = benign/low (level 3, informational). Still log it locally so the
            # dashboard's severity ladder shows the GREEN tier (it drives the "hot now"
            # grade counts), but never forward it as a Wazuh alert. Skip the verdict store too —
            # GREEN is 'normal', not a labeled anomaly for the distilled classifier.
            if ALSO_LOG:
                _log_local(rec)
            continue
        if grade not in ("RED", "AMBER"):
            continue
        # P4: log this accepted alert as a labeled verdict for the Tier-0 distilled classifier.
        _record_verdict(rec)
        sent = submit(rec)
        if grade == "RED" and sent:
            _log_block(rec, "fired")   # manager-side active response was triggered


if __name__ == "__main__":
    main()