#!/usr/bin/env bash
# The first run (run.sh) left two questions open, so this one answers them:
#   D1  is the streak really counted per process? decisive version: traffic
#       that a single edge would ban but two edges do not.
#   D2  how stale is the other edge under continuous traffic? run.sh measured
#       propagation on a cold edge whose snapshot was already past the TTL, so
#       it came out sub-second. Under load the bound is the TTL, and that is
#       the number the OPEN-12 decision needs.
set -euo pipefail
cd "$(dirname "$0")"

export OPENWAF_ADMIN_TOKEN="${OPENWAF_ADMIN_TOKEN:-multi-instance-throwaway}"
A=http://127.0.0.1:18081
B=http://127.0.0.1:18082
S1=203.0.113.101
S2=203.0.113.102
TRACE=.busy-trace

admin() { curl -s -m 10 -H "X-Admin-Token: $OPENWAF_ADMIN_TOKEN" "$@"; }
code()  { curl -s -m 10 -o /dev/null -w '%{http_code}' "$@"; }
xff()   { printf 'X-Forwarded-For: %s' "$1"; }
ms()    { python3 -c 'import time;print(int(time.time()*1000))'; }
say()   { printf '%s\n' "$*"; }

trap 'if [ "${KEEP_UP:-0}" != 1 ]; then docker compose -f compose.yml down >/dev/null 2>&1; fi' EXIT

docker build -q -t openwaf:multi -f ../../Dockerfile ../.. >/dev/null
docker compose -f compose.yml up -d
for n in edge-a edge-b; do
  for _ in $(seq 1 120); do
    [ "$(docker compose -f compose.yml ps -q "$n" | xargs docker inspect --format '{{.State.Health.Status}}')" = healthy ] && break
    sleep 0.5
  done
done
say '== both edges healthy =='

admin -X PUT -H 'Content-Type: application/json' \
  -d '{"mode":"Enforce","geo":"Off","streakThreshold":3,"trustProxyHeaders":true}' "$A/admin-api/policy" >/dev/null
sleep 31
say "  edge-a policy: $(admin "$A/admin-api/policy" | sed -n 's/.*"streakThreshold":\([0-9]*\).*/threshold=\1/p')"
say "  edge-b policy: $(admin "$B/admin-api/policy" | sed -n 's/.*"streakThreshold":\([0-9]*\).*/threshold=\1/p')"

# --- D1: four refusals from one source, two each ----------------------------
say '== D1: 4 refusals from one source, split 2+2 across the edges (threshold 3) =='
admin -X DELETE "$A/admin-api/blocks?source=engine" >/dev/null
admin -X DELETE "$A/admin-api/blocks?source=operator" >/dev/null
sleep 31
for i in 1 2 3 4; do
  if [ $((i % 2)) = 1 ]; then E=$A; else E=$B; fi
  printf '  req %d -> %s\n' "$i" "$(code -H "$(xff "$S1")" "$E/probe")"
done
sleep 2
A1=$(code -H "$(xff "$S1")" "$A/probe"); B1=$(code -H "$(xff "$S1")" "$B/probe")
say "  after 4 shared-IP requests: edge-a=$A1 edge-b=$B1  (a single edge would have banned at 3)"
say "  engine bans in the shared database: $(admin "$A/admin-api/state" | sed -n 's/.*"engineBans":\([0-9]*\).*/\1/p')"

say '== D1b: the same source, 3 more requests to edge-a alone =='
for i in 5 6 7; do printf '  req %d -> %s\n' "$i" "$(code -H "$(xff "$S1")" "$A/probe")"; done
sleep 2
A2=$(code -H "$(xff "$S1")" "$A/probe"); B2=$(code -H "$(xff "$S1")" "$B/probe")
say "  now: edge-a=$A2 edge-b=$B2"

# --- D2: staleness under continuous traffic ---------------------------------
say '== D2: edge-b under continuous traffic while edge-a issues a block =='
: > "$TRACE"
( END=$(( $(date +%s) + 60 )); while [ "$(date +%s)" -lt "$END" ]; do
    printf '%s\t%s\n' "$(ms)" "$(code -H "$(xff "$S2")" "$B/probe")" >> "$TRACE"
  done ) &
LOOPER=$!
sleep 3
WRITE_T0=$(ms)
admin -X POST -H 'Content-Type: application/json' -d "{\"ip\":\"$S2\",\"reason\":\"staleness probe\"}" "$A/admin-api/blocks" >/dev/null
say "  block written on edge-a at t0"
wait $LOOPER
python3 - "$TRACE" "$WRITE_T0" <<'PY'
import sys
t0=int(sys.argv[2]); rows=[]
for line in open(sys.argv[1]):
    ms_,_,code_=line.partition('\t'); rows.append((int(ms_.strip()), code_.strip()))
if not rows: print('no samples'); sys.exit(1)
first_block=next((t for t,c in rows if c in ('301','403')), None)
span=rows[-1][0]-rows[0][0]
print(f"  samples={len(rows)} over {span} ms, request rate ~{len(rows)/(span/1000):.1f}/s")
if first_block is None:
    print('  edge-b never enforced the block during the window')
else:
    print(f'  edge-b started enforcing {first_block-t0} ms after the write (snapshot TTL is 30 s)')
PY
rm -f "$TRACE"
