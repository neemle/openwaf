#!/usr/bin/env bash
# D4 — "just shorten the TTL" is now a deployment change, not a rebuild.
#
# RESULTS.md measured propagation at 23.7 s and then wrote that the TTL was not
# operator-tunable. That was true at the time (RefreshTtl had no configuration
# binding); OPEN-13 made it `OpenWaf:State:RefreshTtlSeconds`, validated 1-300 s,
# reported by /healthz and by /admin-api/state. So option (b) on OPEN-12 has to
# be measured rather than assumed: what does a shorter TTL buy, and what does it
# cost on a request path whose measured p95 was 3.3 ms?
#
# Same stack and same method as run3.sh: edge-b serves a steady 200-only stream
# from one source (a refusal stream would ban its own probe — run2.sh's mistake),
# edge-a writes an operator block at t0, and the first sample edge-b answers as a
# refusal is the propagation number. Run twice: the default 30 s and 5 s.
#
#   ./run4.sh            # both phases
#   TTL=10 ./run4.sh     # one extra value, same method

set -euo pipefail
cd "$(dirname "$0")"

export OPENWAF_ADMIN_TOKEN="${OPENWAF_ADMIN_TOKEN:-multi-instance-throwaway}"
A=http://127.0.0.1:18081
B=http://127.0.0.1:18082
S=203.0.113.141
WINDOW=${WINDOW:-45}
TRACE=.ttl-trace

admin() { curl -s -m 10 -H "X-Admin-Token: $OPENWAF_ADMIN_TOKEN" "$@"; }
code()  { curl -s -m 10 -o /dev/null -w '%{http_code}' "$@"; }
xff()   { printf 'X-Forwarded-For: %s' "$1"; }
ms()    { python3 -c 'import time;print(int(time.time()*1000))'; }

trap 'if [ "${KEEP_UP:-0}" != 1 ]; then docker compose -f compose.yml down >/dev/null 2>&1; fi' EXIT

docker build -q -t openwaf:multi -f ../../Dockerfile ../.. >/dev/null

up() { # up $1 = TTL seconds
  TTL=$1 docker compose -f compose.yml up -d --force-recreate >/dev/null
  for n in edge-a edge-b; do
    for _ in $(seq 1 120); do
      [ "$(docker compose -f compose.yml ps -q "$n" | xargs docker inspect --format '{{.State.Health.Status}}')" = healthy ] && break
      sleep 0.5
    done
  done
  # The value the process actually got, read back rather than assumed from the
  # environment: a typo in the key name would otherwise measure 30 s twice.
  printf '  ttl edge-a=%s edge-b=%s\n' \
    "$(curl -s "$A/healthz" | sed -n 's/.*"snapshotTtlSeconds":\([0-9.]*\).*/\1/p')" \
    "$(curl -s "$B/healthz" | sed -n 's/.*"snapshotTtlSeconds":\([0-9.]*\).*/\1/p')"
  admin -X PUT -H 'Content-Type: application/json' \
    -d '{"mode":"Enforce","geo":"Off","streakThreshold":3,"trustProxyHeaders":true}' "$A/admin-api/policy" >/dev/null
  sleep 31
}

latency() { # what the refresh costs: 200 requests to edge-b's own healthz
  for _ in $(seq 1 200); do curl -s -o /dev/null -w '%{time_total}\n' "$B/healthz"; done |
  python3 -c 'import sys,statistics
v=[float(x)*1000 for x in sys.stdin if x.strip()]
v.sort()
print(f"  request path through edge-b: n={len(v)} p50 {v[len(v)//2]:.2f} ms p95 {v[int(len(v)*0.95)]:.2f} ms max {v[-1]:.2f} ms")'
}

phase() { # $1 = TTL
  echo "== D4: propagation with RefreshTtlSeconds=$1 =="
  up "$1"
  : > "$TRACE"
  ( END=$(( $(date +%s) + WINDOW )); while [ "$(date +%s)" -lt "$END" ]; do
      printf '%s\t%s\n' "$(ms)" "$(code -H "$(xff "$S")" "$B/")" >> "$TRACE"
    done ) &
  LOOPER=$!
  sleep 5
  T0=$(ms)
  admin -X POST -H 'Content-Type: application/json' -d "{\"ip\":\"$S\",\"reason\":\"D4 ttl probe\"}" "$A/admin-api/blocks" >/dev/null
  echo "  block written on edge-a at t0; edge-a answers $(code -H "$(xff "$S")" "$A/")"
  wait $LOOPER
  python3 - "$TRACE" "$T0" "$1" <<'PY'
import sys, collections
t0=int(sys.argv[2]); ttl=int(sys.argv[3]); rows=[]
for line in open(sys.argv[1]):
    ms_,_,c=line.partition('\t'); rows.append((int(ms_.strip()), c.strip()))
span=rows[-1][0]-rows[0][0]
print(f"  samples={len(rows)} over {span} ms (~{len(rows)/(span/1000):.1f} req/s), codes={dict(collections.Counter(c for _,c in rows))}")
first=next((t for t,c in rows if c in ('301','403')), None)
if first is None:
    print(f"  edge-b never enforced inside the {ttl}s+window: the number is a bound, not a measurement")
else:
    print(f"  RESULT ttl={ttl}s -> edge-b enforced {first-t0} ms after the write")
PY
  admin -X DELETE "$A/admin-api/blocks?key=$S" >/dev/null
  latency
  # The per-sample trace is the evidence behind the number, but it is 1200 lines
  # per phase and reproducible; only the summary is kept (run4-output.txt).
  rm -f "$TRACE"
}

if [ -n "${TTL:-}" ]; then phase "$TTL"; else phase 30; phase 5; fi
