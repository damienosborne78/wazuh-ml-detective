#!/usr/bin/env python3
"""
signals.py — human-friendly security signal extractor (parallel sidecar stage).

Reads two read-only Wazuh sources the sidecar already mounts and turns them into
small, human-readable, dashboard-ready aggregates (NO raw PII crosses to the
dashboard; IPs are kept only so the backend can geo/flag them, which is done
server-side on the dashboard host, not here):

  1. /var/ossec/logs/alerts/alerts.json  (live Wazuh alerts)
       -> security_alerts: recent high-value alerts (auth, ossec, syslog, sudo)
          by rule, level and agent, deduped.
  2. /var/ossec/logs/archives/<y>/<M>/ossec-archive-*.json  (newest file)
       -> network_destinations: public (non-private) IPv4 destinations seen,
          per agent, with a last-seen time. Kept so the backend can reverse-DNS
          + geolocate to a country flag. NEVER rendered as raw anything except
          an IP on the dashboard (a destination address, not a secret).
       -> top_programs: journald/log program names by agent + count.

Output: writes a compact JSON snapshot to SIGNALS_FILE (default
/data/cache/signals.json) which status_reporter.py merges into the dashboard
push. It is a PARALLEL stage (run.py PARALLEL), NOT a pipe member — it never
consumes the anomaly stream.

Env:
  SIGNALS_FILE   output JSON path (default /data/cache/signals.json)
  SIGNALS_TTL    seconds before a destination/program drops out of recent (default 3600)
  SIGNALS_MAX    max destinations / alerts to keep (default 25 / 40)
"""
import json
import os
import re
import time
from pathlib import Path

ALERTS_JSON = Path("/var/ossec/logs/alerts/alerts.json")
ARCHIVE_DIR = Path(os.environ.get("ARCHIVE_DIR", "/var/ossec/logs/archives"))
OUT = Path(os.environ.get("SIGNALS_FILE", "/data/cache/signals.json"))
TTL = float(os.environ.get("SIGNALS_TTL", "3600"))
MAX_DEST = int(os.environ.get("SIGNALS_MAX_DEST", "25"))
MAX_ALERTS = int(os.environ.get("SIGNALS_MAX_ALERTS", "40"))
POLL = 5.0

IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")
# Wazuh groups that indicate security-relevant (not informational) alerts.
SECURITY_GROUP_MARKERS = (
    "authentication_failed", "authentication_success", "authentication",
    "syslog", "sshd", "pam", "sudo", "ossec", "attack", "web", "cron",
    "invalid_login", "failed", "policy", "ids", "suricata", "malware",
)
# Program names that are security relevant in journald free text.
SEC_PROGRAM_RE = re.compile(r"(?i)(sshd|sudo|pam_|cron|su\[|login|polkitd|fail2ban)")


def is_private(ip: str) -> bool:
    try:
        o = [int(x) for x in ip.split(".")]
    except ValueError:
        return True
    if len(o) != 4:
        return True
    a, b = o[0], o[1]
    return (
        a == 10 or a == 127 or a == 0
        or (a == 192 and b == 168)
        or (a == 172 and 16 <= b <= 31)
        or (a == 169 and b == 254)
        or (a == 100 and 64 <= b <= 127)   # CGNAT
        or (a == 198 and b in (18, 19))    # benchmark
    )


def newest_archive() -> Path | None:
    """Newest mtime daily JSON archive (mirror bearer.py selection)."""
    if not ARCHIVE_DIR.is_dir():
        return None
    year_dir = max(
        (d for d in ARCHIVE_DIR.iterdir() if d.is_dir() and d.name.isdigit()),
        key=lambda d: d.name, default=None,
    )
    if year_dir is None:
        return None
    month_dir = max(
        (d for d in year_dir.iterdir() if d.is_dir()),
        key=lambda d: d.stat().st_mtime_ns, default=None,
    )
    if month_dir is None:
        return None
    best, best_mt = None, -1.0
    for f in month_dir.iterdir():
        if f.is_file() and re.match(r"^ossec-archive-\d+\.json$", f.name):
            mt = f.stat().st_mtime_ns
            if mt > best_mt:
                best, best_mt = f, mt
    return best


def tail_last(path: Path, nbytes: int):
    """Read the last nbytes of a file (newest lines) without full load."""
    size = path.stat().st_size
    start = max(0, size - nbytes)
    with open(path, "r", errors="replace") as fh:
        fh.seek(start)
        if start > 0:
            fh.readline()  # drop partial first line
        return fh.readlines()


def collect_alerts(now: float, out_alerts: list, seen_rules: set):
    """Pull recent security-relevant events from the live alerts.json tail."""
    if not ALERTS_JSON.exists():
        return
    try:
        lines = tail_last(ALERTS_JSON, 1 << 22)  # last 4 MB
    except OSError:
        return
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        rule = e.get("rule") or {}
        groups = rule.get("groups") or []
        grp_txt = " ".join(groups)
        level = int(rule.get("level") or 0)
        desc = rule.get("description") or ""
        # keep security-relevant: high level, or matching a group marker/program
        if level < 5 and not any(m in grp_txt.lower() for m in SECURITY_GROUP_MARKERS):
            continue
        ag = e.get("agent") or {}
        agent = ag.get("name") if isinstance(ag, dict) else None
        # Attribution fix: alerts injected via the manager queue get their agent
        # field OVERRIDDEN by analysisd to the manager (000 / wazuh.manager), so the
        # alert's agent.name is useless for sidecar-synthesized RED alerts. The sidecar
        # stamps the REAL target host in data.ml_agent — prefer that, fall back to the
        # Wazuh agent name for genuine on-agent events.
        data = e.get("data") or {}
        ml_agent = data.get("ml_agent") if isinstance(data, dict) else None
        if ml_agent:
            agent = ml_agent
        # dedupe rule+agent so the card isn't flooded by same event
        key = (rule.get("id"), agent)
        if key in seen_rules:
            # still bump a counter-ish recency via the same key count
            continue
        seen_rules.add(key)
        if len(out_alerts) >= MAX_ALERTS:
            break
        ts = e.get("timestamp", "")
        out_alerts.append({
            "ts": ts, "level": level, "group": (groups[0] if groups else ""),
            "desc": desc or rule.get("group") or "alert",
            "agent": agent or "?", "rule": rule.get("id"),
            "location": e.get("location") or "",
        })


def collect_network(now: float, dest_map: dict, prog_map: dict, seen_key: set):
    """Scan the newest archive for public IPv4 destinations + program names."""
    arch = newest_archive()
    if arch is None:
        return
    try:
        lines = tail_last(arch, 1 << 21)  # last 2 MB
    except OSError:
        return
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(e, dict):
            continue
        fl = e.get("full_log") or ""
        ag = e.get("agent") or {}
        agent = ag.get("name") if isinstance(ag, dict) else "?"
        if not fl:
            continue
        for ip in IPV4_RE.findall(fl):
            if is_private(ip):
                continue
            if len(dest_map) >= MAX_DEST * 3:
                break
            k = (ip, agent)
            if k in seen_key:
                dest_map[k]["last"] = now
                dest_map[k]["count"] += 1
            else:
                seen_key.add(k)
                dest_map[k] = {"ip": ip, "agent": agent, "count": 1, "last": now}
        # program detection from syslog/journald prefix "MON DD HH:MM:SS host prog[pid]:"
        # or "Mon DD HH:MM:SS prog[pid]:". Capture the program token before '[' or ':'.
        # Skip obvious non-program tokens (timestamps, hostnames, numbers).
        m = re.search(r"\s(\S+?)(?:\[\d+\]|:)[:\s]", fl)
        if m:
            prog = m.group(1).rstrip(":")
            if (prog and not prog[0].isdigit() and prog not in ("Dec", "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov")
                    and re.match(r"^[A-Za-z][\w.:+/-]{1,40}$", prog) and "=" not in prog and "," not in prog):
                pk = (prog, agent)
                if len(prog_map) < 40:
                    prog_map[pk] = prog_map.get(pk, 0) + 1
        # keep only recent seen
        for k in list(dest_map):
            if now - dest_map[k]["last"] > TTL:
                dest_map.pop(k, None)


def build(now: float):
    alerts = []
    seen_rules = set()
    collect_alerts(now, alerts, seen_rules)
    # order alerts: newest ts first, then by level desc
    alerts.sort(key=lambda a: (a.get("ts", ""), a.get("level", 0)), reverse=True)
    alerts = alerts[:MAX_ALERTS]

    dest_map = {}
    prog_map = {}
    seen_key = set()
    collect_network(now, dest_map, prog_map, seen_key)

    dests = sorted(dest_map.values(), key=lambda d: d["count"], reverse=True)[:MAX_DEST]
    progs = sorted(
        [{"program": p, "agent": a, "count": c} for (p, a), c in prog_map.items()],
        key=lambda x: x["count"], reverse=True,
    )[:25]

    return {
        "ts": int(now),
        "security_alerts": alerts,
        "network_destinations": dests,
        "top_programs": progs,
    }


def main():
    while True:
        try:
            snap = build(time.time())
            OUT.parent.mkdir(parents=True, exist_ok=True)
            tmp = OUT.with_suffix(".tmp")
            tmp.write_text(json.dumps(snap))
            tmp.replace(OUT)
        except Exception as e:
            print("signals error:", e, flush=True)
        time.sleep(POLL)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass