#!/usr/bin/env python3
"""
status_reporter.py — push the sidecar's live status to an optional dashboard.

Periodically POSTs a compact JSON "threat-intel status" snapshot to a configurable
dashboard endpoint (JSON body, single request). It is OPTIONAL: if no endpoint is
configured (STATUS_URL unset) the reporter is a no-op and the anomaly pipeline runs
fine without it.

The snapshot is derived only from the sidecar's OWN SQLite cache + logged alerts —
it contains no raw Wazuh data and no secrets. Fields are chosen to feed a
threat-hunting card suite (severity volume, per-agent, top talkers/decoders,
recent anomalies, cache health).

Env:
  STATUS_URL           optional endpoint to push the status JSON to (if empty, disabled)
  AR_STATE_URL         optional endpoint polling the Active-Response armed state
  DELETED_URL          optional endpoint polling a server-side delete ledger
  REPORT_INTERVAL_S    interval between pushes (default 5)
  SQLITE_DB            same sidecar cache DB as other stages
  ALERT_LOG            path to logged_alerts.ndjson (ALSO_LOG sink) if present
"""
import json
import os
import sqlite3
import urllib.request
import time
from pathlib import Path

URL = os.environ.get("STATUS_URL", "")
AR_STATE_URL = os.environ.get("AR_STATE_URL", "")
AR_STATE_FILE = os.environ.get("AR_STATE_FILE", "/data/cache/ar_armed.json")
INTERVAL = float(os.environ.get("REPORT_INTERVAL_S", "5"))
DB = os.environ.get("SQLITE_DB", "/data/cache/anomaly_cache.sqlite")
LOG = os.environ.get("ALERT_LOG", "/data/logged_alerts.ndjson")


def fetch_ar_state() -> dict:
    """Read the Active Response Protection armed state from the dashboard backend.
    This is the toggle's enforcement hook: the writer reads the file we drop here and
    only forwards RED to the manager when armed. Fail-closed: any error => armed=False."""
    try:
        req = urllib.request.Request(AR_STATE_URL, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read().decode())
            return {"armed": bool(data.get("armed")), "blocks": int(data.get("blocks") or 0)}
    except Exception:
        return {"armed": False, "blocks": 0}


def persist_ar_state(state: dict) -> None:
    try:
        p = Path(AR_STATE_FILE)
        tmp = str(p) + ".tmp"
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(tmp, "w") as fh:
            fh.write(json.dumps(state))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, str(p))   # atomic, so the writer never sees a partial read
    except Exception:
        pass


def connect_db(sqlite_db: str):
    c = sqlite3.connect(sqlite_db)
    c.execute("PRAGMA busy_timeout=5000")  # wait out a write lock, don't error
    return c


GLOBAL_DB = os.environ.get("GLOBAL_DB", "/var/ossec/queue/db/global.db")


def agent_status() -> dict:
    """Live per-agent connection state from the manager's global.db (last_keepalive).
    This is the dashboard's green/red dot source — 'is this agent really connected to
    the manager right now'. Connected = keepalive within AGENT_STALE_MS. Agents are
    keyed by NAME (matches top_talkers/normalized display names) and also id."""
    try:
        stale_ms = float(os.environ.get("AGENT_STALE_MS", "120000"))  # 2 min
        c = sqlite3.connect(GLOBAL_DB)
        c.row_factory = sqlite3.Row
        now = int(time.time())
        out = {"by_name": {}, "by_id": {}, "ts": now}
        for row in c.execute("SELECT id,name,last_keepalive,connection_status FROM agent WHERE id<>0"):
            rid = row["id"]; name = row["name"] or ""
            lk = row["last_keepalive"] or 0
            age = max(0, now - lk) if lk else -1
            conn = row["connection_status"]
            # 'active' from the manager is authoritative; also treat recent keepalive as up.
            connected = bool(conn == "active" and (age >= 0 and age < stale_ms / 1000))
            rec = {"id": rid, "name": name, "age_s": age, "connection_status": conn, "connected": connected}
            out["by_name"][name] = rec
            out["by_id"][str(rid)] = rec
        return out
    except Exception:
        return {"by_name": {}, "by_id": {}, "ts": int(time.time())}


def read_names(sqlite_db: str):
    """hash -> {name, kind}, for resolving dashboard display names."""
    m = {}
    try:
        c = connect_db(sqlite_db)
        for h, name, kind in c.execute("SELECT h, name, kind FROM names"):
            m[h] = {"name": name, "kind": kind}
    except Exception:
        pass
    return m


def count(sqlite_db: str, table: str) -> int:
    try:
        c = connect_db(sqlite_db)
        return c.execute("select count(*) from %s" % table).fetchone()[0]
    except Exception:
        return 0


def top_corpus(sqlite_db: str, names, limit: int = 8) -> list:
    out = []
    try:
        c = connect_db(sqlite_db)
        rows = c.execute(
            "select norm, count, last_seen from corpus order by count desc limit ?",
            (limit,),
        ).fetchall()
        for norm, cnt, last in rows:
            parts = (norm or "").split("|")
            agent_h, dec_h, loc_h = (parts[i] if len(parts) > i else "" for i in range(3))
            def nm(h, fallback, allow_empty=True):
                m = names.get(h)
                if m and m.get("name"):
                    if m["name"] == "?" and not allow_empty:
                        return ""   # empty decoder/location -> hide, don't show hash
                    return m["name"]
                return "" if (not allow_empty and h and h in ("e3b0c44298fc1c149afbf4c8",)) else fallback
            out.append({
                "agent": nm(agent_h, agent_h or "?"),
                "decoder": nm(dec_h, dec_h or "?", allow_empty=False),
                "location": nm(loc_h, loc_h or "?", allow_empty=False),
                "count": cnt,
                "last": last,
            })
    except Exception:
        pass
    return out


def mitre_coverage(sqlite_db: str, limit: int = 14) -> dict:
    """MITRE ATT&CK coverage from the events lake (P1): live counts of events per tactic +
    untagged/unknown. This is the honest 'what can we observe from journald' map — blind-spot
    card for the dashboard. Derived only from the sidecar's own hashed lake.

    Each tactic also carries a `detail` map so the dashboard's per-tactic drill-down shows real
    datapoints (top hosts / event sources / locations / techniques) with counts — resolved to
    human names via the sidecar's local `names` table (hashes never leave the cache). Computed
    in a fixed number of GROUP-BY passes (not per-tactic), so it stays cheap on a ~5s push."""
    try:
        c = connect_db(sqlite_db)
        rows = c.execute(
            "select coalesce(mitre_tactic,'(untagged)') as tac, count(*) from events "
            "group by tac order by 2 desc limit ?", (limit,)).fetchall()
        total = sum(r[1] for r in rows)
        tactics = [{"tactic": r[0], "count": r[1]} for r in rows]
        names = read_names(sqlite_db)

        def nm(hsh):
            m = names.get(hsh or "")
            return (m.get("name") if m and m.get("name") else (hsh or "?"))

        detail = {}
        # bounded: for each tactic keep the top N hosts/decoders/locations/techniques
        TOP = 12
        # 1x pass per dimension (not per tactic) — GROUP BY tactic+dim keeps it one scan each
        for dim, col, key in (
                ("hosts", "agent", "agent"),
                ("decoders", "decoder", "decoder"),
                ("locations", "location", "location"),
                ("techniques", "mitre_technique_name", "technique")):
            q = "select coalesce(mitre_tactic,'(untagged)') as tac, coalesce(nullif({0},''),'?') as v, " \
                "count(*) as n from events group by tac, v order by tac, n desc".format(col)
            per = {}
            for tac, v, n in c.execute(q):
                per.setdefault(tac, []).append({"name": nm(v), "count": n})
            for tac, arr in per.items():
                detail.setdefault(tac, {})[key] = arr[:TOP]
        for t in tactics:
            d = detail.get(t["tactic"], {})
            t["detail"] = {
                "hosts": d.get("agent", []),
                "decoders": d.get("decoder", []),
                "locations": d.get("location", []),
                "techniques": d.get("technique", []),
            }
        return {"total": total, "tactics": tactics}
    except Exception:
        return {"total": 0, "tactics": []}


def signal_health(sqlite_db: str, recent: list) -> dict:
    """Detection health / noise proxy. Per-signal (tier+kind) alert volume from the recent
    alerts, plus a 'noise share' = % of recent alerts from the noisiest signal — the card that
    tells you WHICH detector cries wolf, so noisy rules can be tuned. Verdict-accurate counts
    come later as the feedback loop (P4) accrues approved grades; for now the *volume* split
    is the honest, always-available signal."""
    try:
        c = connect_db(sqlite_db)
    except Exception:
        c = None
    from collections import Counter
    per = Counter()
    by_tier = Counter()
    grades = Counter()
    hosts_per = {}   # signal -> Counter(agent_name)  so the card can say WHO is shouting
    for a in recent:
        sig = "{}:{}".format(str(a.get("tier") or "?"), str(a.get("kind") or "?"))
        per[sig] += 1
        by_tier[str(a.get("tier") or "?")] += 1
        gr = str(a.get("grade") or "UNKNOWN").upper()
        grades[gr if gr in ("RED", "AMBER", "GREEN") else "UNKNOWN"] += 1
        ag = str(a.get("agent_name") or "").strip()
        if ag:
            hp = hosts_per.setdefault(sig, Counter())
            hp[ag] += 1
    n = sum(per.values())
    def _hosts(sig):
        c = hosts_per.get(sig)
        if not c:
            return []
        tot = sum(c.values()) or 1
        return [{"agent": k, "count": v, "share": round(v / tot, 2)}
                for k, v in c.most_common(3)]
    rows = []
    for k, v in per.most_common(8):
        rows.append({"signal": k, "count": v, "hosts": _hosts(k)})
    noise_top = max(per.values(), default=0)
    return {
        "recent_total": n,
        "signals": rows,
        "tiers": [{"tier": k, "count": v} for k, v in by_tier.most_common()],
        "grades": dict(grades),
        # noise share = share of recent volume from the single noisiest signal (0..1); high =
        # one detector dominated the window and is the tuning priority.
        "noise_share": round(noise_top / n, 3) if n else 0.0,
    }


def last_alerts(log_path: str, names, limit: int = 100) -> list:
    out = []
    seen_keys = set()
    try:
        p = Path(log_path)
        if not p.exists():
            return out
        lines = p.read_text(errors="replace").strip().splitlines()
        inverted = lines[::-1]  # newest first
        for line in inverted:
            if len(out) >= limit:
                break
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            key = (rec.get("kind"), rec.get("key"), rec.get("tier"))
            if key in seen_keys:
                continue  # dedupe repeated identical alerts (sequence spam)
            seen_keys.add(key)
            out.append({
                "ts": rec.get("ts"),
                "tier": rec.get("tier"),
                "grade": rec.get("grade"),
                "kind": rec.get("kind"),
                # stable identity: carry the sidecar's key so the dashboard's delete-bin
                # produces a key that survives re-emission (ts/detail change every push).
                "key": rec.get("key") if rec.get("key") is not None else None,
                "score": rec.get("score"),
                "detail": rec.get("detail"),
                "agent_name": rec.get("agent_name", ""),
                "decoder_name": rec.get("decoder_name", ""),
                "location_name": rec.get("location_name", ""),
            })
    except Exception:
        pass
    return out


_last_good = {}   # fallback so a transient DB read failure never blanks the cards
SIGNALS_FILE = os.environ.get("SIGNALS_FILE", "/data/cache/signals.json")


def count_blocks(log_path: str) -> int:
    """Count manager-side active-response block events the writer fired for RED alerts
    (a counter the dashboard shows as 'N threats blocked'). Counts 'fired' only."""
    n = 0
    try:
        p = Path(log_path)
        if p.exists():
            for line in p.read_text(errors="replace").splitlines():
                if line:
                    try:
                        if json.loads(line).get("action") == "fired":
                            n += 1
                    except ValueError:
                        pass
    except Exception:
        pass
    return n


def read_signals() -> dict:
    """Merge the parallel signals.py extractor's snapshot (if any)."""
    try:
        p = Path(SIGNALS_FILE)
        if p.exists():
            return json.loads(p.read_text())
    except (OSError, ValueError):
        pass
    return {}


def snapshot() -> dict:
    now = int(time.time())
    names = read_names(DB)
    try:
        events_seen = count(DB, "seen")
        corpus_rows = count(DB, "corpus")
        triage_calls = count(DB, "triage")
        top_talkers = top_corpus(DB, names)
        recent_alerts = last_alerts(LOG, names)
        snap = {
            "ts": now,
            "source": "wazuh-ml-sidecar",
            "events_seen": events_seen,
            "corpus_rows": corpus_rows,
            "triage_calls": triage_calls,
            "top_talkers": top_talkers,
            "recent_alerts": recent_alerts,
            # live count of RED active-response blocks the manager fired (dashboard badge)
            "ar_blocks": count_blocks(os.environ.get("AR_BLOCKS_FILE", "/data/cache/ar_blocks.ndjson")),
            # dashboard cards: MITRE coverage map (what we can observe from journald) +
            # detection health / noise proxy (which signal fires and dominates).
            "mitre_coverage": mitre_coverage(DB),
            "signal_health": signal_health(DB, recent_alerts),
            "agent_status": agent_status(),   # live green/red per-agent (global.db keepalive)
        }
        snap.update(read_signals())   # security_alerts / network_destinations / top_security_programs
    except Exception:
        snap = {
            "ts": now,
            "source": "wazuh-ml-sidecar",
            "events_seen": 0,
            "corpus_rows": 0,
            "triage_calls": 0,
            "top_talkers": [],
            "recent_alerts": [],
        }
    # Keep the last non-empty read so a momentary lock/failure doesn't show nothing.
    if snap["events_seen"] or snap["top_talkers"] or snap["recent_alerts"]:
        _last_good.update(snap)
    elif _last_good:
        snap = dict(_last_good)
        snap["ts"] = now
    return snap


def post(payload: dict) -> bool:
    try:
        req = urllib.request.Request(
            URL,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status == 200
    except Exception:
        return False


DELETED_URL = os.environ.get("DELETED_URL", "")


def fetch_deleted_keys() -> set:
    """Pull the dashboard backend's delete ledger (the bin's real source-purge hook).
    Returns the set of keys the operator deleted on the bin; empty on any error."""
    try:
        req = urllib.request.Request(DELETED_URL, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read().decode())
            return set(data.get("keys") or [])
    except Exception:
        return set()


def purge_feed(deleted: set) -> int:
    """Remove lines from logged_alerts.ndjson whose delete-key is in the deleted ledger.
    Streaming + atomic so the dashboard 'delete' bin becomes a TRUE source purge (the
    RED/test alert is physically gone from the feed, not just filtered). Rewrites only
    when there is at least one match. Returns count removed (or 0 / not-applicable)."""
    if not deleted:                                     # nothing to purge
        return 0
    if not LOG or not Path(LOG).exists():
        return 0
    removed = 0
    tmp = LOG + ".purge.tmp"
    try:
        with open(LOG, "r", errors="replace") as fi, open(tmp, "w") as fo:
            for line in fi:
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    fo.write(line + "\n"); continue
                # rebuild the SAME delete key the backend/dashboard compute:
                #   alert|<tier>|<kind>|<key>   (stable when key present)
                key = rec.get("key")
                k = ""
                if key is not None:
                    k = "alert|%s|%s|%s" % (rec.get("tier") or "", rec.get("kind") or "", key)
                else:
                    # no stable key -> fall back to ts+score+detail (volatile; rare)
                    ts = rec.get("ts") or ""
                    sc = rec.get("score")
                    sc = sc if isinstance(sc, (int, float)) else 0.0
                    k = "alert|%s|%s|%s|%s|%s" % (rec.get("tier") or "", rec.get("kind") or "",
                                                  ts, sc, (rec.get("detail") or "")[:40])
                if k in deleted:
                    removed += 1
                    continue
                fo.write(line + "\n")
        if removed:
            import os as _os
            _os.replace(tmp, LOG)                        # atomic swap
        else:
            _os_rm = __import__("os").remove
            try: _os_rm(tmp)
            except OSError: pass
        return removed
    except Exception:
        try:
            import os as _os; _os.remove(tmp)
        except OSError:
            pass
        return 0


def main():
    if not URL:
        # No status endpoint configured — this sidecar is running WITHOUT a dashboard.
        # Idle sleep so the process stays alive but does nothing (no crash spam).
        print("status_reporter disabled (STATUS_URL unset) — running without a dashboard", flush=True)
        while True:
            time.sleep(INTERVAL)
    while True:
        try:
            # Poll the dashboard's AR state every cycle and persist it for the writer's
            # fail-closed gate (only RED forwarded to the manager when armed).
            ar = fetch_ar_state()
            persist_ar_state(ar)
            # TRUE source-purge hook: pull the bin's deleted-key ledger and physically
            # remove those records from logged_alerts.ndjson (not just serve-time filter).
            try:
                removed = purge_feed(fetch_deleted_keys())
                if removed:
                    print("purged %d deleted records from feed" % removed, flush=True)
            except Exception as e:
                print("purge error:", e, flush=True)
            payload = snapshot()
            payload["ar_armed"] = ar["armed"]
            ok = post(payload)
            if ok:
                print("status pushed ts=%d events=%d ar=%s" % (payload["ts"], payload["events_seen"], ar["armed"]), flush=True)
            else:
                print("status push failed (retrying)", flush=True)
        except KeyboardInterrupt:
            break
        except Exception as e:
            print("status reporter error:", e, flush=True)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()