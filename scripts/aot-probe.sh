#!/usr/bin/env bash
# What a NativeAOT edge actually does on this tree, measured rather than argued.
#
# This is not a gate. It is the reproduction of a verdict: the AOT build compiles,
# starts, and creates its own schema, and then every EF query it makes fails,
# because EF cannot compile a LINQ query at run time in a NativeAOT binary and the
# only alternative — precompiling them at build time — does not produce compilable
# code for this model. Run it when the EF version changes, before deciding again
# whether AOT is worth the price.
#
#   scripts/aot-probe.sh              # publish + start + curl
#   scripts/aot-probe.sh --regen      # regenerate the EF compiled model first
#
# Needs the NativeAOT toolchain (clang/lld) and takes a few minutes: the ILC step
# alone is over a minute. It is deliberately not in `ci-gates.sh all` — a machine
# without clang would then report a build failure as if the product were broken.
#
# The compiled model is generated for sqlite, the provider the shipped image uses,
# and is compiled into the binary only under -p:OpenWafCompiledModel=true; the
# framework-dependent build still builds its model at start-up and serves both
# providers. See dotnet/OpenWaf.Infrastructure/OpenWaf.Infrastructure.csproj.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

RUNTIME=$(dotnet --info 2>/dev/null | sed -n 's/^ *RID: *//p' | head -1)
[ -n "$RUNTIME" ] || { printf 'cannot work out this RID from the dotnet --info output\n' >&2; exit 2; }
PUBLISH=dotnet/OpenWaf.Edge/bin/Release/net10.0/$RUNTIME/publish
BIN=$PUBLISH/OpenWaf.Edge

if [ "${1:-}" = "--regen" ]; then
  printf '\n=== regenerate the EF compiled model (sqlite) ===\n'
  rm -rf dotnet/OpenWaf.Infrastructure/Persistence/CompiledModel
  # OPENWAF_MIGRATE_PROVIDER=sqlite: the design-time factory defaults to postgres,
  # and a postgres compiled model in a sqlite image is a different kind of broken.
  (cd dotnet && OPENWAF_MIGRATE_PROVIDER=sqlite dotnet ef dbcontext optimize \
     --project OpenWaf.Infrastructure --startup-project OpenWaf.Infrastructure \
     --context OpenWafDbContext --namespace OpenWaf.Infrastructure.Persistence.CompiledModel \
     --output-dir Persistence/CompiledModel) || { printf 'compiled model generation failed\n' >&2; exit 1; }
fi

printf '\n=== publish NativeAOT (%s) ===\n' "$RUNTIME"
# IlcTreatWarningsAsErrors=false and the two NoWarn codes are what let the build
# finish at all: EF's assemblies produce IL2104/IL3053 trim warnings and the
# schema step still calls three design-time APIs. Those are recorded, not hidden —
# the counts are printed below from the same log.
AOT_LOG=/tmp/openwaf-aot-publish.log
(cd dotnet && dotnet publish OpenWaf.Edge/OpenWaf.Edge.csproj -c Release -r "$RUNTIME" \
   -p:PublishAot=true -p:InvariantGlobalization=true -p:DebugType=none \
   -p:OpenWafCompiledModel=true -p:NoWarn=IL2026%3BIL3050 \
   -p:IlcTreatWarningsAsErrors=false) >"$AOT_LOG" 2>&1
publish_status=$?
# The warning count only means something if the ILC actually ran. An up-to-date
# publish skips "Generating native code" and would otherwise report zero warnings
# for a build that produced no output at all.
generated=no
grep -q 'Generating native code' "$AOT_LOG" && generated=yes
printf 'publish exit %s; native code generated: %s; IL warnings: %s; errors: %s\n' \
  "$publish_status" "$generated" "$(grep -c ' warning IL[0-9]' "$AOT_LOG")" \
  "$(grep -c ' error ' "$AOT_LOG")"
[ "$publish_status" -eq 0 ] || { tail -20 "$AOT_LOG"; exit 1; }
[ -x "$BIN" ] || { printf 'no native binary at %s\n' "$BIN" >&2; exit 1; }
# Absolute, because --contentRoot is resolved against the binary's own directory
# rather than the caller's: measured, a relative one came back doubled
# (…/publish/dotnet/OpenWaf.Edge/…/publish/) and the host died in
# DirectoryNotFoundException before it could say anything useful.
PUBLISH="$(cd "$PUBLISH" && pwd)"
printf 'native binary: %s bytes\n' "$(wc -c < "$BIN" | tr -d ' ')"

EDGE_PORT=${EDGE_PORT:-18077}
UP_PORT=${UP_PORT:-18078}
DB=/tmp/openwaf-aot-probe-$$.db
LOG=/tmp/openwaf-aot-probe-edge.log
TOKEN=aot-probe-token
rm -f "$DB" "$DB-shm" "$DB-wal"

cleanup() {
  [ -n "${EDGE_PID:-}" ] && kill "$EDGE_PID" 2>/dev/null
  [ -n "${UP_PID:-}" ] && kill "$UP_PID" 2>/dev/null
  rm -f "$DB" "$DB-shm" "$DB-wal"
}
trap cleanup EXIT

mkdir -p /tmp/openwaf-upstream && printf 'aot probe upstream\n' > /tmp/openwaf-upstream/body.txt
python3 -m http.server "$UP_PORT" --bind 127.0.0.1 -d /tmp/openwaf-upstream >/dev/null 2>&1 &
UP_PID=$!

# OPENWAF_SCHEMA=script is the point of the exercise: EnsureCreated and
# GenerateCreateScript both go through EF's design-time model, which a NativeAOT
# build refuses outright, so the DDL is generated at build time and read out of
# the binary. The schema-script gate keeps that file equal to what the model
# generates.
ASPNETCORE_URLS="http://127.0.0.1:$EDGE_PORT" \
OPENWAF_ADMIN_TOKEN="$TOKEN" \
OPENWAF_SCHEMA=script \
ConnectionStrings__OpenWaf="Data Source=$DB" \
Database__Provider=sqlite \
OpenWaf__Policy__Mode=Enforce \
OpenWaf__Policy__TrustProxyHeaders=true \
OpenWaf__Policy__StreakThreshold=3 \
ReverseProxy__Clusters__upstream__Destinations__upstream1__Address="http://127.0.0.1:$UP_PORT/" \
  "$BIN" --contentRoot "$PUBLISH" >"$LOG" 2>&1 &
EDGE_PID=$!

for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:$EDGE_PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.25
done

pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then pass=$((pass+1)); printf '  ok   %-52s %s\n' "$1" "$3"
  else fail=$((fail+1)); printf '  FAIL %-52s expected %s, got %s\n' "$1" "$2" "$3"; fi
}
code() { curl -s -o /dev/null -m 5 -w '%{http_code}' "$@"; }

printf '\n=== the schema step ===\n'
tables=$(python3 -c "import sqlite3;print(len([r for r in sqlite3.connect('$DB').execute(\"select name from sqlite_master where type='table' and name != 'sqlite_sequence'\")]))" 2>/dev/null || echo 0)
check 'tables the shipped DDL created' 12 "$tables"

printf '\n=== the curl assertions ===\n'
check 'healthz answers'                       200 "$(code "http://127.0.0.1:$EDGE_PORT/healthz")"
check 'a request reaches the upstream'        200 "$(code "http://127.0.0.1:$EDGE_PORT/body.txt")"
check 'an operator block is accepted'         204 "$(code -X POST -H "Authorization: Bearer $TOKEN" \
        -H 'Content-Type: application/json' \
        -d '{"ip":"198.51.100.7","reason":"aot probe","redirectTo":"https://honeypot.example.org/"}' \
        "http://127.0.0.1:$EDGE_PORT/admin-api/blocks")"
check 'the blocked source is redirected'      301 "$(code -H 'X-Forwarded-For: 198.51.100.7' \
        "http://127.0.0.1:$EDGE_PORT/body.txt")"
ban=""
for _ in 1 2 3 4; do ban="$ban $(code -H 'X-Forwarded-For: 203.0.113.66' "http://127.0.0.1:$EDGE_PORT/probe")"; done
check 'four probes draw the streak ban'       " 403 403 403 403" "$ban"
check 'the state surface answers'             200 "$(code -H "Authorization: Bearer $TOKEN" \
        "http://127.0.0.1:$EDGE_PORT/admin-api/state")"
HEALTHCHECK_PORT="$EDGE_PORT" "$BIN" --healthcheck >/dev/null 2>&1
check 'the healthcheck mode answers 0'        0 "$?"

printf '\npassed %s, failed %s\n' "$pass" "$fail"
printf '\n=== what the edge said about its own queries ===\n'
grep -c "Query wasn't precompiled and dynamic code isn't supported with NativeAOT" "$LOG" \
  | sed 's/^/  queries refused at run time: /'
grep -c "Application startup exception" "$LOG" | sed 's/^/  startup exceptions: /'
printf '  full log: %s\n' "$LOG"
[ "$fail" -eq 0 ] || exit 1
