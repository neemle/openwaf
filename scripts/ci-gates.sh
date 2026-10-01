#!/usr/bin/env bash
# One file says what each gate *is*, so "what CI runs" and "what an operator ran
# before pushing" stop being two different claims. CI calls one gate per step, so
# the job log still names the gate that failed; `all` runs them in order and
# stops at the first failure.
#
#   scripts/ci-gates.sh restore|build|unit|integration|smoke|image|compose-smoke|all
#
# OPENWAF_ADMIN_TOKEN is required by the compose gate; the value is not a secret,
# it is a throwaway for a stack that exists only inside the run.

set -euo pipefail
cd "$(dirname "$0")/.."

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

case "${1:-all}" in
  restore)       restore ;;
  build)         build ;;
  unit)          unit ;;
  integration)   integration ;;
  smoke)         smoke ;;
  image)         image ;;
  compose-smoke) compose_smoke ;;
  all)
    restore; build; unit; integration; smoke; image; compose_smoke
    printf '\nall gates passed\n'
    ;;
  *)
    printf 'usage: %s restore|build|unit|integration|smoke|image|compose-smoke|all\n' "$0" >&2
    exit 2
    ;;
esac
