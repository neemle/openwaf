#!/usr/bin/env bash
# Measures what a two-edge deployment actually does, on the deployable image and
# the production provider (PostgreSQL). Prints a line per measurement and writes
# results.json next to this script.
#
#   ./run.sh            build, measure, tear down
#   KEEP_UP=1 ./run.sh  leave the stack running afterwards
#
# Needs docker and curl. Nothing else about the machine is assumed.

set -euo pipefail
cd "$(dirname "$0")"

export OPENWAF_ADMIN_TOKEN="${OPENWAF_ADMIN_TOKEN:-multi-instance-throwaway}"
A=http://127.0.0.1:18081
B=http://127.0.0.1:18082
SRC=203.0.113.77
RESULTS=results.json
KV=.results-kv
T0=$(date +%s)

admin() { curl -s -m 10 -H "X-Admin-Token: $OPENWAF_ADMIN_TOKEN" "$@"; }
code()  { curl -s -m 10 -o /dev/null -w '%{http_code}' "$@"; }
xff()   { printf 'X-Forwarded-For: %s' "$1"; }
ms()    { python3 -c 'import time;print(int(time.time()*1000))'; }
say()   { printf '%s\n' "$*"; }
kv()    { printf '%s\t%s\n' "$1" "$2" >> "$KV"; }
psql_() { docker compose -f compose.yml exec -T db psql -U openwaf -d openwaf -q -v ON_ERROR_STOP=1 "$@"; }

: > "$KV"
trap 'if [ "${KEEP_UP:-0}" != 1 ]; then docker compose -f compose.yml down >/dev/null 2>&1; fi' EXIT

say '== building the deployable image =='
docker build -t openwaf:multi -f ../../Dockerfile ../.. >/dev/null

say '== starting: one postgres, one upstream, two edges (both migrate on boot) =='
docker compose -f compose.yml up -d

for n in edge-a edge-b; do
  for _ in $(seq 1 120); do
    [ "$(docker compose -f compose.yml ps -q "$n" | xargs docker inspect --format '{{.State.Health.Status}}')" = healthy ] && break
    sleep 0.5
  done
  say "  $n health: $(docker compose -f compose.yml ps -q "$n" | xargs docker inspect --format '{{.State.Health.Status}}')"
done

# --- M1: two processes racing schema creation on the same database -----------
say '== M1: concurrent migrations on one database =='
MIG=$(psql_ -tAc "select count(*) from \"__EFMigrationsHistory\"" | tr -d '[:space:]')
TBL=$(psql_ -tAc "select count(*) from information_schema.tables where table_schema='public'" | tr -d '[:space:]')
ERRS=$(docker compose -f compose.yml logs edge-a edge-b 2>&1 | grep -ci 'exception\|refresh failed\|already exists' || true)
say "  migration history rows: $MIG   public tables: $TBL   error-looking log lines: $ERRS"
kv migrations "$MIG"; kv tables "$TBL"; kv startup_log_errors "$ERRS"

# --- M2: streaks are per process --------------------------------------------
say '== M2: one source, five refusals, round-robin over two edges (threshold 3) =='
admin -X DELETE "$A/admin-api/blocks?source=engine" >/dev/null
admin -X PUT -H 'Content-Type: application/json' \
  -d '{"mode":"Enforce","geo":"Off","streakThreshold":3,"trustProxyHeaders":true}' "$A/admin-api/policy" >/dev/null
sleep 31   # the policy write lands in the shared database; the other edge picks it up on its next refresh
for i in 1 2 3 4 5; do
  if [ $((i % 2)) = 1 ]; then E=$A; else E=$B; fi
  printf '  req %d -> %s\n' "$i" "$(code -H "$(xff "$SRC")" "$E/probe")"
done
A_ANS=$(code -H "$(xff "$SRC")" "$A/probe")
B_ANS=$(code -H "$(xff "$SRC")" "$B/probe")
say "  sixth request, same source: edge-a=$A_ANS  edge-b=$B_ANS"
kv divergence_edge_a "$A_ANS"; kv divergence_edge_b "$B_ANS"

# --- M3: how long until the other edge enforces a ban it did not issue ------
say '== M3: propagation of an engine ban from the edge that issued it =='
BAN_T0=$(ms)
for _ in $(seq 1 120); do
  [ "$(code -H "$(xff "$SRC")" "$B/probe")" = 403 ] && break
  sleep 0.5
done
PROP1=$(( $(ms) - BAN_T0 ))
say "  edge-b enforced it after ${PROP1} ms (snapshot TTL is 30 s, hardcoded)"
kv propagation_ms_thin "$PROP1"

# --- M4: the same at the size a real block list reaches ---------------------
say '== M4: seed 2000 operator blocks + 2000 allow entries + 200 country rules =='
psql_ <<'SQL'
INSERT INTO block_entries ("SourceKey","Source","CreatedAt","Reason")
SELECT format('10.%s.%s.%s', (i/65536)%256, (i/256)%256, i%256), 0, now(), 'seed'
FROM generate_series(1,2000) AS i ON CONFLICT ("SourceKey","Source") DO NOTHING;
INSERT INTO allow_entries ("Match","Note","CreatedAt")
SELECT format('10.255.%s.%s', (i/256)%256, i%256), 'seed', now()
FROM generate_series(1,2000) AS i ON CONFLICT ("Match") DO NOTHING;
INSERT INTO country_rules ("Code","Name","IsAllowed","UpdatedAt")
SELECT format('%s%s', chr(65+(i/26)%26), chr(65+i%26)), 'seed', true, now()
FROM generate_series(1,200) AS i ON CONFLICT ("Code") DO NOTHING;
SQL
for _ in $(seq 1 120); do
  CNT=$(admin "$B/admin-api/state" | sed -n 's/.*"operatorBlocks":\([0-9]*\).*/\1/p')
  [ "${CNT:-0}" -ge 2000 ] && break
  sleep 0.5
done
say "  edge-b snapshot now holds: $(admin "$B/admin-api/state")"
kv snapshot_blocks_at_edge_b "$CNT"

say '== M4a: the three queries a snapshot refresh runs, timed by psql =='
TIMINGS=$(psql_ -c '\timing on' -c 'select * from block_entries' -c 'select * from allow_entries' -c 'select * from country_rules' 2>&1 | grep -i '^Time:')
say "$TIMINGS"
kv psql_timings "$(printf '%s' "$TIMINGS" | tr '\n' '|')"

say '== M4b: request path with the fat snapshot (200 x /healthz through edge-b) =='
LAT=$(for _ in $(seq 1 200); do curl -s -o /dev/null -w '%{time_total}\n' "$B/healthz"; done)
STATS=$(printf '%s\n' "$LAT" | python3 -c 'import sys,statistics as s
v=sorted(float(x)*1000 for x in sys.stdin)
q=lambda p: v[min(len(v)-1,int(len(v)*p))]
print(f"p50={q(0.5):.2f}ms p95={q(0.95):.2f}ms max={v[-1]:.2f}ms")')
say "  $STATS"
kv request_latency_fat "$STATS"

say '== M4c: propagation of an operator block at that size =='
admin -X POST -H 'Content-Type: application/json' -d '{"ip":"203.0.113.99","reason":"propagation probe"}' "$A/admin-api/blocks" >/dev/null
PROP_T0=$(ms)
for _ in $(seq 1 120); do
  C=$(code -H "$(xff 203.0.113.99)" "$B/probe")
  if [ "$C" = 301 ] || [ "$C" = 403 ]; then break; fi
  sleep 0.5
done
PROP2=$(( $(ms) - PROP_T0 ))
say "  edge-b enforced the operator block after ${PROP2} ms"
kv propagation_ms_fat "$PROP2"

say '== M5: does the shared database double-count observations? =='
OBS_A=$(admin "$A/admin-api/observations?limit=500" | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))')
OBS_B=$(admin "$B/admin-api/observations?limit=500" | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))')
say "  observation rows visible from edge-a: $OBS_A   from edge-b: $OBS_B"
kv observations_a "$OBS_A"; kv observations_b "$OBS_B"

python3 - "$KV" "$RESULTS" "$T0" <<'PY'
import json,sys,time
rows={}
for line in open(sys.argv[1]):
    k,_,v=line.rstrip('\n').partition('\t'); rows[k]=v
rows['measured_at_utc']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
rows['wall_seconds']=int(time.time())-int(sys.argv[3])
json.dump(rows,open(sys.argv[2],'w'),indent=2)
print('wrote',sys.argv[2])
PY
