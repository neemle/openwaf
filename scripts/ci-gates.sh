#!/usr/bin/env bash
# One file says what each gate *is*, so "what CI runs" and "what an operator ran
# before pushing" stop being two different claims. CI calls one gate per step, so
# the job log still names the gate that failed; `all` runs them in order and
# stops at the first failure.
#
#   scripts/ci-gates.sh restore|build|unit|integration|smoke|image|compose-smoke|all
#   scripts/ci-gates.sh console   (needs a real Chromium; not part of `all`)
#
# Not here on purpose: scripts/geo-db-freshness.sh. It asks the vendor what the
# newest geo database is, so it is the one gate that talks to the internet, and
# putting it behind `all` would make the offline claim below false. It has its own
# scheduled job (.github/workflows/geo-freshness.yml).
#
# OPENWAF_ADMIN_TOKEN defaults below to the same throwaway CI uses; set it to
# override. Nothing here talks to anything outside the run.

set -euo pipefail
cd "$(dirname "$0")/.."

# The compose gate needs an admin token for the stack it starts. It is not a
# secret — that stack exists only inside this run and is torn down on exit — but
# requiring it meant `ci-gates.sh all` stopped at the last gate for anyone who
# forgot to export one, which made the one-command entry point a lie. Same value
# CI uses, overridable by the caller.
export OPENWAF_ADMIN_TOKEN="${OPENWAF_ADMIN_TOKEN:-ci-only-throwaway}"

banner() { printf '\n\033[1m=== gate: %s ===\033[0m\n' "$1"; }

restore()       { banner restore;       dotnet restore dotnet/OpenWaf.slnx; }

# TreatWarningsAsErrors is set in Directory.Build.props, so this is also the
# warning gate.
build()         { banner build;         dotnet build dotnet/OpenWaf.slnx -c Release --no-restore; }

unit()          { banner unit;          dotnet test dotnet/OpenWaf.Tests.Unit/OpenWaf.Tests.Unit.csproj -c Release --no-build; }

integration()   { banner integration;   dotnet test dotnet/OpenWaf.Tests.Integration/OpenWaf.Tests.Integration.csproj -c Release --no-build; }

smoke()         { banner smoke;         ./scripts/smoke.sh; }

# The plain build the README shows, plus its size: the compose path would hide a
# Dockerfile regression that this step catches.
image()         { banner image;         docker build -t openwaf:ci .; docker image ls openwaf:ci --format '{{.Repository}}:{{.Tag}} {{.Size}}'; }

compose_smoke() { banner compose-smoke; ./scripts/compose-smoke.sh; }

# The browser gate over the operator page. It is a gate, so it lives here too and
# CI calls it by the same name. It is NOT part of `all`: it needs a real
# Chromium, and a machine without one exits 2 ("cannot run"), which is a
# different answer from 1 ("the page is wrong") and would otherwise make the
# one-command entry point unrunnable. Run it explicitly before pushing a change
# to the console.
console()       { banner console;       ./scripts/console-smoke.sh; }

case "${1:-all}" in
  restore)       restore ;;
  build)         build ;;
  unit)          unit ;;
  integration)   integration ;;
  smoke)         smoke ;;
  image)         image ;;
  compose-smoke) compose_smoke ;;
  console)       console ;;
  all)
    restore; build; unit; integration; smoke; image; compose_smoke
    printf '\nall gates passed\n'
    printf 'NOT included above: console (needs a real Chromium; exits 2 without one).\n'
    printf 'If the console changed, run: %s console\n' "$0"
    ;;
  *)
    printf 'usage: %s restore|build|unit|integration|smoke|image|compose-smoke|console|all\n' "$0" >&2
    exit 2
    ;;
esac
