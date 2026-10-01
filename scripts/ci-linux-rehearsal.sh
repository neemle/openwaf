#!/usr/bin/env bash
# Run the CI gates on the operating system the runner uses, without a runner.
#
# Every green number this project has quoted was produced on macOS. The workflow
# runs on ubuntu-latest. That gap is where a first CI run dies: a gate that
# passes on darwin and fails on linux is not a gate, it is a local habit. This
# script closes the part of the gap that can be closed at a desk.
#
#   scripts/ci-linux-rehearsal.sh            # restore, build, unit, integration, smoke
#   LINUX_IMAGE=… scripts/ci-linux-rehearsal.sh
#
# What it does NOT cover, and why: compose-smoke needs a docker daemon inside
# the container (the runner has one natively), and the console gate needs a real
# Chromium. Those two stay macOS-verified until the workflow runs somewhere that
# has both.
#
# The tree is copied, not mounted: Linux-built binaries landing in a macOS
# working tree make the next local `--no-build` run try to exec an ELF binary.

set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=${LINUX_IMAGE:-mcr.microsoft.com/dotnet/sdk:10.0}
WORK=$(mktemp -d /tmp/openwaf-linux.XXXXXX)
trap 'rm -rf "$WORK"' EXIT

echo "copying the tree (no .git, no build output) into $WORK"
tar --exclude='./.git' --exclude='bin' --exclude='obj' -cf - . | tar -xf - -C "$WORK"

echo "image: $IMAGE"
status=0
docker run --rm \
  -v "$WORK:/src" -w /src \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
  "$IMAGE" bash -euo pipefail -c '
    echo "== what the container is =="
    uname -srm
    grep -m1 PRETTY_NAME /etc/os-release
    cd dotnet && echo "sdk resolving global.json: $(dotnet --version)" && cd ..

    echo "== gate: restore =="
    dotnet restore dotnet/OpenWaf.slnx

    echo "== gate: build (TreatWarningsAsErrors) =="
    dotnet build dotnet/OpenWaf.slnx -c Release --no-restore

    echo "== gate: unit =="
    dotnet test dotnet/OpenWaf.Tests.Unit/OpenWaf.Tests.Unit.csproj -c Release --no-build

    echo "== gate: integration =="
    dotnet test dotnet/OpenWaf.Tests.Integration/OpenWaf.Tests.Integration.csproj -c Release --no-build

    # The smoke script uses `python3 -m http.server` as the upstream it knows
    # nothing about. The runner image has python3; the dotnet sdk image does
    # not, so install it here rather than skip the gate.
    echo "== python3 for the smoke upstream =="
    command -v python3 || { apt-get update -qq && apt-get install -y -qq python3 >/dev/null; }
    python3 --version

    echo "== gate: smoke =="
    ./scripts/smoke.sh
  ' || status=$?
if [ "$status" -eq 0 ]; then
  printf '\nlinux rehearsal passed: restore, build, unit, integration, smoke on %s\n' "$IMAGE"
else
  printf '\nlinux rehearsal FAILED (exit %s) — this is exactly what the first CI run would have hit\n' "$status"
fi
exit "$status"
