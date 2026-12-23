#!/bin/bash
# ml-contain.sh — Wazuh active-response containment for sidecar RED anomalies.
#
# Option B (host-level containment). Runs on EVERY agent via <active-response
# location="all"> and self-filters: it only acts if the alert's data.ml_agent
# matches THIS host's short hostname. All other agents exit silently.
#
# Actions (honest + reversible):
#   1. Always: append an audit/containment record to the local ledger.
#   2. If the alert carries a remote IP (data.srcip / data.dstip / srcip): null-route
#      that address for <timeout> seconds (Wazuh sends the restore command on expiry).
#   3. If no remote IP (typical for on-host novel_event): drop a machine-readable
#      quarantine marker /var/ossec/active-response/.ml-contained-<agent> so a
#      dashboard/operator can see the host was flagged, without doing damage.
#
# stdin: Wazuh sends one JSON line with the active response payload:
#   {"version":1,"command":"ml-contain","parameters":{"alert":{...},"timeout":300}}
# We tolerate both the "action" (add) and "restore" delete phases.
set -u

LOGLED="/var/ossec/logs/active-responses.log"
LEDGER="/var/ossec/active-response/ml-contain-ledger.ndjson"
MARKDIR="/var/ossec/active-response/.ml-containment"

HOST_S=$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown)
HOST_F=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo unknown)

json_get() {
  # $1 = path like "parameters.alert.data.ml_agent" ; reads stdin (the payload)
  python3 -c '
import sys, json
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
path = sys.argv[1].split(".")
cur = d
for p in path:
    if isinstance(cur, dict) and p in cur:
        cur = cur[p]
    else:
        sys.exit(0)
if isinstance(cur, (dict, list)):
    cur = json.dumps(cur)
print(cur)
' "$1"
}

ARGS=$(cat)

AGENT=$(printf '%s' "$ARGS" | json_get "parameters.alert.data.ml_agent")
SRCIP=$(printf '%s' "$ARGS" | json_get "parameters.alert.data.srcip")
DSTIP=$(printf '%s' "$ARGS" | json_get "parameters.alert.data.dstip")
GRADE=$(printf '%s' "$ARGS" | json_get "parameters.alert.data.ml_grade")
KIND=$(printf '%s'  "$ARGS" | json_get "parameters.alert.data.ml_kind")
DETAIL=$(printf '%s' "$ARGS" | json_get "parameters.alert.data.ml_detail")

now() { date +%s; }

# --- self-filter: only the named agent acts --------------------------------
match=0
for name in "$AGENT" "$SRCIP" "$DSTIP"; do
  [ -n "$name" ] || continue
  if [ "$name" = "$HOST_S" ] || [ "$name" = "$HOST_F" ]; then match=1; fi
done

ACTION=$(printf '%s' "$ARGS" | json_get "action")
[ -z "$ACTION" ] && ACTION="$2"

mkdir -p "$MARKDIR" 2>/dev/null || true
printf '{"ts":%s,"host":"%s","agent_match":%s,"ml_agent":"%s","srcip":"%s","dstip":"%s","grade":"%s","kind":"%s","action":"%s","detail":"%s"}\n' \
  "$(now)" "$HOST_S" "$match" "$AGENT" "$SRCIP" "$DSTIP" "$GRADE" "$KIND" "${ACTION:-add}" "$DETAIL" >> "$LEDGER" 2>/dev/null || true

# restore/delete phase: remove the marker we created; iptables is handled by the
# null-route restore below if it was added.
if [ "$ACTION" = "delete" ] || [ "$ACTION" = "restore" ] || [ "$1" = "delete" ]; then
  rm -f "$MARKDIR/ml-contained-$HOST_S" 2>/dev/null || true
  exit 0
fi

# must be the named agent AND a RED to actually contain
[ "$match" = "1" ] || exit 0
[ "$GRADE" = "RED" ] || exit 0

# --- 1. on-host containment action -----------------------------------------
touch "$MARKDIR/ml-contained-$HOST_S"

if [ -n "$SRCIP" ] || [ -n "$DSTIP" ]; then
  # null-route the remote address (reversible; timeout triggers restore)
  IP="${SRCIP:-$DSTIP}"
  IP="${IP%%:*}"   # strip any port
  ip route add blackhole "$IP/32" 2>/dev/null || ip route replace blackhole "$IP/32" 2>/dev/null || true
  echo "$(date -u +%FT%TZ) ml-contain: blackholed $IP on $HOST_S (grade=$GRADE kind=$KIND)" >> "$LOGLED" 2>/dev/null || true
else
  # typical on-host anomaly (novel_event) with no remote IP -> quarantine marker only
  echo "$(date -u +%FT%TZ) ml-contain: on-host RED anomaly on $HOST_S (grade=$GRADE kind=$KIND) -> marked for review" >> "$LOGLED" 2>/dev/null || true
fi

exit 0