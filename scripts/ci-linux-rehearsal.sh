#!/usr/bin/env bash
# Run the CI gates on the operating system the runner uses, without a runner.
#
# Every green number this project has quoted was produced on macOS. The workflow
# runs on ubuntu-latest. That gap is where a first CI run dies: a gate that
# passes on darwin and fails on linux is not a gate, it is a local habit. This
# script closes the part of the gap that can be closed at a desk.
#
#   scripts/ci-linux-rehearsal.sh              # source gates, then the compose gate
#   scripts/ci-linux-rehearsal.sh source       # restore, build, unit, integration, smoke
#   scripts/ci-linux-rehearsal.sh compose      # compose-smoke against the host daemon
#
# Covered: the dotnet suites and smoke.sh (Ubuntu 24.04, the same SDK family the
# runner installs) and compose-smoke.sh (Alpine container, linux image build,
# the host daemon doing the work). Not covered: the console gate, which needs a
# real Chromium — that one stays macOS-verified until this workflow actually
# executes somewhere that has one.

set -euo pipefail
cd "$(dirname "$0")/.."

STAGE=${1:-all}
SOURCE_IMAGE=${SOURCE_IMAGE:-mcr.microsoft.com/dotnet/sdk:10.0}
COMPOSE_IMAGE=${COMPOSE_IMAGE:-docker:cli}
DOCKER_SOCKET=${DOCKER_SOCKET:-/var/run/docker.sock}
OPENWAF_ADMIN_TOKEN=${OPENWAF_ADMIN_TOKEN:-ci-only-throwaway}
export OPENWAF_ADMIN_TOKEN DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1

source_status=0
compose_status=0
compose_ran=0

if [ "$STAGE" = all ] || [ "$STAGE" = source ]; then
  WORK=$(mktemp -d /tmp/openwaf-linux.XXXXXX)
  trap 'rm -rf "$WORK"' EXIT
  echo "copying the tree (no .git, no build output) into $WORK"
  # A copy, not a mount: Linux-built binaries landing in a macOS working tree
  # make the next local `--no-build` try to exec an ELF file.
  tar --exclude='./.git' --exclude='bin' --exclude='obj' -cf - . | tar -xf - -C "$WORK"

  echo "== source gates in $SOURCE_IMAGE =="
  docker run --rm -v "$WORK:/src" -w /src \
    -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 \
    "$SOURCE_IMAGE" bash -euo pipefail -c '
      echo "-- what the container is --"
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

      # smoke.sh uses `python3 -m http.server` as the upstream it knows nothing
      # about. The runner image has python3; the dotnet sdk image does not.
      echo "== python3 for the smoke upstream =="
      command -v python3 || { apt-get update -qq && apt-get install -y -qq python3 >/dev/null; }
      python3 --version

      echo "== gate: smoke =="
      ./scripts/smoke.sh
    ' || source_status=$?
fi

if [ "$STAGE" = all ] || [ "$STAGE" = compose ]; then
  if [ ! -S "$DOCKER_SOCKET" ]; then
    echo "compose stage SKIPPED: no docker socket at $DOCKER_SOCKET"
  else
    compose_ran=1
    echo "== compose gate in $COMPOSE_IMAGE, driven by the host daemon =="
    # The repo is mounted at the SAME absolute path it has on the host, because
    # the daemon that builds the image resolves the build context on its own
    # side of the mount: a different path inside the container would send
    # `compose build` looking for a context that does not exist there.
    # docker:cli ships no bash and no curl, both of which the gate uses, so the
    # container adds them itself.
    # The stack is created by the host daemon, so its published port lives in
    # the host's namespace, not this container's: the first run of this stage
    # reached the docker API fine (the image's own HEALTHCHECK assertion passed)
    # and got curl code 000 on every HTTP assertion, because 127.0.0.1 inside
    # the container is the container. EDGE is the gate's own override for
    # exactly this, pointed at the gateway.
    docker run --rm \
      -v "$PWD:$PWD" -w "$PWD" \
      -v "$DOCKER_SOCKET:/var/run/docker.sock" \
      --add-host=host.docker.internal:host-gateway \
      -e OPENWAF_ADMIN_TOKEN \
      -e EDGE="${EDGE:-http://host.docker.internal:8080}" \
      "$COMPOSE_IMAGE" sh -euo pipefail -c '
        echo "-- what the container is --"
        uname -srm 2>/dev/null || grep -m1 NAME /etc/os-release
        docker --version
        docker compose version
        # compose-smoke.sh asserts over JSON with python3 (jcount/jget) and
        # reads the clock with it; the first Linux run of this stage failed 23
        # of 27 assertions for nothing but a missing python3. The runner image
        # has python3; a bare container does not.
        command -v bash    >/dev/null || apk add --no-cache bash    >/dev/null
        command -v curl    >/dev/null || apk add --no-cache curl    >/dev/null
        command -v python3 >/dev/null || apk add --no-cache python3 >/dev/null
        echo "== gate: compose-smoke =="
        bash ./scripts/compose-smoke.sh
      ' || compose_status=$?
  fi
fi

if [ "$STAGE" = compose ]; then
  source_verdict='not run'
elif [ "$source_status" -eq 0 ]; then
  source_verdict='PASS'
else
  source_verdict="FAIL ($source_status)"
fi

if [ "$compose_ran" -eq 0 ]; then
  compose_verdict='skipped (no docker socket)'
elif [ "$compose_status" -eq 0 ]; then
  compose_verdict='PASS'
else
  compose_verdict="FAIL ($compose_status)"
fi

echo
echo '== rehearsal summary =='
printf '  source gates (restore/build/unit/integration/smoke): %s\n' "$source_verdict"
printf '  compose gate: %s\n' "$compose_verdict"
printf '  console gate: not covered here (needs a real Chromium)\n'

[ "$source_status" -eq 0 ] && [ "$compose_status" -eq 0 ]
