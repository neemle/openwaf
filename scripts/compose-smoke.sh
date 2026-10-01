#!/usr/bin/env bash
# End-to-end smoke test against the *deployed image*, not the source tree.
#
# scripts/smoke.sh proves the binary. This proves the ship shape: the chiseled
# image starts, its HEALTHCHECK reports healthy, and the four pillars behave
# over a real socket with a real upstream (nginx) behind them — streak ban,
# per-source isolation, operator block, allowlist precedence, country deny.
#
# Sources are simulated with X-Forwarded-For and TrustProxyHeaders turned on
# through the admin API, which is the only way to exercise "this source is
# banned, that one is not" from one client, and doubles as a check that the
# admin policy write lands on the wire rather than only in the API.
#
# Usage: OPENWAF_ADMIN_TOKEN=... scripts/compose-smoke.sh
#        KEEP_UP=1 ... to leave the stack running afterwards.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 1
: "${OPENWAF_ADMIN_TOKEN:?set OPENWAF_ADMIN_TOKEN before running, or run scripts/ci-gates.sh compose-smoke (it defaults a throwaway for the stack it starts itself)}"
export OPENWAF_ADMIN_TOKEN
EDGE=${EDGE:-http://127.0.0.1:8080}
SCANNER=203.0.113.66
BYSTANDER=198.51.100.99
OFFICE=198.51.100.7
GEO_IP=${GEO_IP:-8.8.8.8}
PASS=0; FAIL=0

check() {
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); printf '  ok   %-54s %s\n' "$1" "$3"
  else FAIL=$((FAIL+1)); printf '  FAIL %-54s expected %s, got %s\n' "$1" "$2" "$3"; fi
}
admin() { curl -s -m 10 -H "X-Admin-Token: $OPENWAF_ADMIN_TOKEN" "$@"; }
# jcount/jget evaluate a python expression over the JSON on stdin. `b`/`o` is
# the list, and the predicate is written once here instead of being re-sedged
# per assertion — sed over JSON silently returns the first match of anything.
jcount() { python3 -c "import json,sys
d=json.load(sys.stdin); print(sum(1 for b in d if $1))"; }
jget()   { python3 -c "import json,sys
d=json.load(sys.stdin)
for o in d:
    if $1: print(o.get('$2') or ''); break"; }
code()  { curl -s -m 10 -o /dev/null -w '%{http_code}' "$@"; }
hdr()   { curl -s -m 10 -D - -o /dev/null "$@" | tr -d '\r'; }
xff()   { printf 'X-Forwarded-For: %s' "$1"; }

cleanup() {
  admin -X PUT -H 'Content-Type: application/json' \
    -d '{"mode":"Enforce","geo":"Off","streakThreshold":10,"trustProxyHeaders":false}' "$EDGE/admin-api/policy" >/dev/null
  admin -X DELETE "$EDGE/admin-api/blocks?source=engine" >/dev/null
  [ "${KEEP_UP:-0}" = 1 ] || docker compose down >/dev/null 2>&1
}
trap cleanup EXIT

echo '- starting the stack'
docker compose up -d --build >/dev/null 2>&1 || { echo "compose up failed"; exit 1; }
for _ in $(seq 1 120); do curl -fsS "$EDGE/healthz" >/dev/null 2>&1 && break; sleep 0.5; done

CID=$(docker compose ps -q edge)
# The image's own HEALTHCHECK is the probe (a chiseled base has no shell), so
# this waits for it rather than for the port: the port answers long before the
# first check has run.
for _ in $(seq 1 120); do
  [ "$(docker inspect --format '{{.State.Health.Status}}' "$CID")" = healthy ] && break
  sleep 0.5
done
check 'image HEALTHCHECK reports healthy' 'healthy' "$(docker inspect --format '{{.State.Health.Status}}' "$CID")"
check 'healthz says ok'                'ok'      "$(curl -s "$EDGE/healthz" | sed -n 's/.*"status":"\([^"]*\)".*/\1/p')"
check 'geo database is loaded'         'true'    "$(curl -s "$EDGE/healthz" | sed -n 's/.*"geoLoaded":\([^,]*\).*/\1/p')"
check 'healthz names the geo database' 'yes'     "$(curl -s "$EDGE/healthz" | grep -q '"geoDatabase":"DBIP' && echo yes || echo no)"

# The geo pin is a build ARG, and this compose file mounts a named volume at
# /app/geoip that Docker seeds from the image only when the volume is first
# created. So a rebuilt image can be running last month's database and every
# geo assertion below still passes — the policy is enforced on a database nobody
# chose. Compare what the container loaded with what the Dockerfile asked for.
# The month prefix is enough because dbip stamps the release with the 1st of its
# own month (observed: 2026-09-01T01:32:45 and 2026-10-01). If that ever changes,
# this assertion goes red first, which is the safer direction for a gate.
PINNED=$(awk -F= '/^ARG DBIP_VERSION=/{print $2; exit}' Dockerfile)
BUILT=$(curl -s "$EDGE/healthz" | sed -n 's/.*"geoBuiltAt":"\([0-9]\{4\}-[0-9]\{2\}\)[^"]*".*/\1/p')
if [ -n "$BUILT" ] && [ "$BUILT" = "$PINNED" ]; then
  PASS=$((PASS+1)); printf '  ok   %-54s %s\n' 'the loaded geo database is the pinned one' "$BUILT"
else
  FAIL=$((FAIL+1))
  printf '  FAIL %-54s Dockerfile pins %s, the container loaded %s\n' \
    'the loaded geo database is the pinned one' "$PINNED" "${BUILT:-no build date}"
  printf '       a named volume is seeded once: docker volume rm %s\n' \
    "$(docker compose config --name 2>/dev/null || basename "$PWD")_openwaf-geoip"
fi
check 'admin api rejects no token'     '401'     "$(code "$EDGE/admin-api/blocks")"

# Start from a known state. Engine bans only — an operator's manual list is
# never touched by this script, and the volume may hold a real deployment's
# rows, so `compose down -v` is deliberately not used here.
admin -X DELETE "$EDGE/admin-api/blocks?source=engine" >/dev/null

echo '- admin policy write reaches the wire'
admin -X PUT -H 'Content-Type: application/json' \
  -d '{"mode":"Enforce","geo":"Off","streakThreshold":3,"banDurationMinutes":60,"trustProxyHeaders":true}' \
  "$EDGE/admin-api/policy" >/dev/null
check 'mode is Enforce on the wire' 'Enforce' "$(curl -s "$EDGE/healthz" | sed -n 's/.*"mode":"\([^"]*\)".*/\1/p')"

echo '- streak ban (N=3)'
for i in 1 2 3; do
  check "probe $i from the scanner reaches the upstream" '404' "$(code -H "$(xff "$SCANNER")" "$EDGE/wp-login.php")"
done
now_ms() { python3 -c 'import time;print(int(time.time()*1000))'; }
t0=$(now_ms); lag=0; c=''
for _ in $(seq 1 40); do
  c=$(code -H "$(xff "$SCANNER")" "$EDGE/xmlrpc.php")
  [ "$c" = 403 ] && break
  lag=$(( $(now_ms) - t0 ))
  sleep 0.25
done
check 'the scanner is now banned'        '403' "$c"
check 'a bystander is unaffected'        '404' "$(code -H "$(xff "$BYSTANDER")" "$EDGE/wp-login.php")"
check 'ban carries Retry-After'          'yes' "$(hdr -H "$(xff "$SCANNER")" "$EDGE/xmlrpc.php" | grep -qi '^retry-after:' && echo yes || echo no)"
check 'ban names its reason'             'yes' "$(curl -s -H "$(xff "$SCANNER")" "$EDGE/xmlrpc.php" | grep -q 'consecutive refusals' && echo yes || echo no)"
check 'engine ban is listed for the scanner' '1' "$(admin "$EDGE/admin-api/blocks" | jcount "b['sourceKey']=='$SCANNER'")"
check 'a banned source still reaches the console' '200' "$(code -H "$(xff "$SCANNER")" "$EDGE/admin")"
check 'the console markup carries no token' 'yes' "$(curl -s "$EDGE/admin" | grep -q "$OPENWAF_ADMIN_TOKEN" && echo no || echo yes)"
check 'the console is html, not a proxy miss' 'text/html' "$(curl -s -o /dev/null -w '%{content_type}' "$EDGE/admin" | cut -d';' -f1)"
printf '  info enforcement lag after the ban was written: %s ms\n' "${lag:-0}"

echo '- clearing only engine bans leaves the operator list alone'
admin -X POST -H 'Content-Type: application/json' \
  -d "{\"ip\":\"$OFFICE\",\"reason\":\"confirmed scraper\",\"redirectTo\":\"https://honeypot.example.org/\"}" \
  "$EDGE/admin-api/blocks" >/dev/null
check 'operator block redirects' '301' "$(code -H "$(xff "$OFFICE")" "$EDGE/any/path")"
check 'redirect target is honoured' 'https://honeypot.example.org/' \
  "$(hdr -H "$(xff "$OFFICE")" "$EDGE/any/path" | sed -n 's/^[Ll]ocation: //p')"
admin -X DELETE "$EDGE/admin-api/blocks?source=engine" >/dev/null
check 'the scanner passes again once its ban is cleared' '404' "$(code -H "$(xff "$SCANNER")" "$EDGE/xmlrpc.php")"
check 'operator block survives the clear' '301' "$(code -H "$(xff "$OFFICE")" "$EDGE/any/path")"

echo '- allowlist outranks the operator block'
admin -X POST -H 'Content-Type: application/json' -d "{\"match\":\"$OFFICE\",\"note\":\"smoke\"}" "$EDGE/admin-api/allow" >/dev/null
check 'allowlisted source gets through' '404' "$(code -H "$(xff "$OFFICE")" "$EDGE/any/path")"
ALLOW_ID=$(admin "$EDGE/admin-api/allow" | sed -n 's/.*"id":\([0-9]*\).*/\1/p' | head -1)
admin -X DELETE "$EDGE/admin-api/allow/$ALLOW_ID" >/dev/null
check 'block returns when the allow entry goes' '301' "$(code -H "$(xff "$OFFICE")" "$EDGE/any/path")"
admin -X DELETE "$EDGE/admin-api/blocks?source=operator" >/dev/null

echo '- country deny list'
check 'the geo source reaches the upstream while geo is off' '404' "$(code -H "$(xff "$GEO_IP")" "$EDGE/no-such-page")"
# The observation stream is deliberately coalesced (one durable upsert per
# source per ObservationWriteInterval), so the evidence appears on a timer, not
# on the request. Wait for it instead of assuming a second is enough.
for _ in $(seq 1 40); do
  COUNTRY=$(admin "$EDGE/admin-api/observations?limit=200" | jget "o['sourceKey']=='$GEO_IP'" lastCountryCode)
  [ -n "${COUNTRY:-}" ] && break
  sleep 0.5
done
printf '  info %s resolves to %s in the bundled database\n' "$GEO_IP" "${COUNTRY:-unknown}"
if [ -n "${COUNTRY:-}" ]; then
  admin -X PUT "$EDGE/admin-api/countries/$COUNTRY?allowed=false" >/dev/null
  admin -X PUT -H 'Content-Type: application/json' -d '{"geo":"DenyList"}' "$EDGE/admin-api/policy" >/dev/null
  check "a denied country is refused" '451' "$(code -H "$(xff "$GEO_IP")" "$EDGE/no-such-page")"
  check 'another source still passes' '404' "$(code -H "$(xff "$BYSTANDER")" "$EDGE/wp-login.php")"
  admin -X PUT "$EDGE/admin-api/countries/$COUNTRY?allowed=true" >/dev/null
  admin -X PUT -H 'Content-Type: application/json' -d '{"geo":"Off"}' "$EDGE/admin-api/policy" >/dev/null
  check 'geo off restores the country' '404' "$(code -H "$(xff "$GEO_IP")" "$EDGE/no-such-page")"
else
  FAIL=$((FAIL+1)); printf '  FAIL %-54s no country resolved for %s\n' 'geo pillar' "$GEO_IP"
fi

echo
printf 'compose smoke: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
