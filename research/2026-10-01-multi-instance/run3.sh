#!/usr/bin/env bash
# D2, done right. run2.sh's looper hammered /probe, which is a refusal, so the
# looper banned its own source inside a second and the staleness number came out
# negative. Here the traffic is a 200 from the upstream: the source stays clean,
# and the only thing that can change the answer is the other edge's block.
set -euo pipefail
cd "$(dirname "$0")"

export OPENWAF_ADMIN_TOKEN="${OPENWAF_ADMIN_TOKEN:-multi-instance-throwaway}"
A=http://127.0.0.1:18081
B=http://127.0.0.1:18082
S=203.0.113.140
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
admin -X PUT -H 'Content-Type: application/json' \
  -d '{"mode":"Enforce","geo":"Off","streakThreshold":3,"trustProxyHeaders":true}' "$A/admin-api/policy" >/dev/null
sleep 31

say '== D3: edge-b takes a steady 200-only stream from one source; edge-a blocks it =='
: > "$TRACE"
( END=$(( $(date +%s) + 75 )); while [ "$(date +%s)" -lt "$END" ]; do
    printf '%s\t%s\n' "$(ms)" "$(code -H "$(xff "$S")" "$B/")" >> "$TRACE"
  done ) &
LOOPER=$!
sleep 5
T0=$(ms)
admin -X POST -H 'Content-Type: application/json' -d "{\"ip\":\"$S\",\"reason\":\"staleness probe\"}" "$A/admin-api/blocks" >/dev/null
say "  block written on edge-a at t0; edge-a now answers $(code -H "$(xff "$S")" "$A/")"
wait $LOOPER
python3 - "$TRACE" "$T0" <<'PY'
import sys, collections
t0=int(sys.argv[2]); rows=[]
for line in open(sys.argv[1]):
    ms_,_,c=line.partition('\t'); rows.append((int(ms_.strip()), c.strip()))
span=rows[-1][0]-rows[0][0]
print(f"  samples={len(rows)} over {span} ms (~{len(rows)/(span/1000):.1f} req/s), codes={dict(collections.Counter(c for _,c in rows))}")
first=next((t for t,c in rows if c in ('301','403')), None)
if first is None: print('  edge-b never enforced the block inside the window')
else: print(f'  edge-b started enforcing {first-t0} ms after the write (hardcoded snapshot TTL: 30000 ms)')
PY
cp "$TRACE" busy-trace.tsv 2>/dev/null || true
rm -f "$TRACE"
