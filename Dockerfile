# syntax=docker/dockerfile:1.7
#
# openwaf edge — framework-dependent publish on a chiseled distroless runtime.
#
# Why not NativeAOT: the reference deployment (~/work/neemle/landing) tried it
# and recorded the reason in its Dockerfile — EF Core under AOT needs every LINQ
# query precompiled and every request/response shape annotated, and the size win
# washes out against the chiseled runtime base. Not relitigated here.
#
# Stages:
#   1. restore  – NuGet layer, cached independently of source changes
#   2. build    – framework-dependent publish, debug artefacts stripped
#   3. runtime  – mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled, no shell
#
# HEALTHCHECK re-executes the binary in --healthcheck mode: a chiseled base has
# no shell, no wget and no curl, so the binary is the only probe available.

ARG DOTNET_VERSION=10.0

FROM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS restore
WORKDIR /src
COPY dotnet/global.json dotnet/Directory.Build.props dotnet/NuGet.Config dotnet/OpenWaf.slnx ./
COPY dotnet/OpenWaf.Domain/OpenWaf.Domain.csproj                       OpenWaf.Domain/
COPY dotnet/OpenWaf.Infrastructure/OpenWaf.Infrastructure.csproj       OpenWaf.Infrastructure/
COPY dotnet/OpenWaf.Edge/OpenWaf.Edge.csproj                           OpenWaf.Edge/
COPY dotnet/OpenWaf.Tests.Unit/OpenWaf.Tests.Unit.csproj               OpenWaf.Tests.Unit/
COPY dotnet/OpenWaf.Tests.Integration/OpenWaf.Tests.Integration.csproj OpenWaf.Tests.Integration/
RUN dotnet restore OpenWaf.Edge/OpenWaf.Edge.csproj

FROM restore AS build
COPY dotnet/ ./
RUN dotnet publish OpenWaf.Edge/OpenWaf.Edge.csproj \
      -c Release \
      -p:DebugType=none \
      -p:DebugSymbols=false \
      -o /publish/api \
 && cd /publish/api \
 && rm -f *.pdb \
 && rm -rf BuildHost-net472 BuildHost-netcore

# Stage the volume mount points with app:app ownership — a chiseled image has
# no shell, so there is no mkdir at runtime.
RUN mkdir -p /publish/data /publish/geoip

# GeoIP: dbip-city-lite, free and redistributable, same MMDB binary format as
# MaxMind. Kept under the legacy GeoLite2-Country.mmdb name so one env var
# covers both, and the reader sniffs Metadata.DatabaseType rather than trusting
# the filename — a city database stored under a country name is exactly the
# trap the reference repo documented.
#
# DBIP_VERSION is pinned, which means the database ages with the image. /healthz
# reports the loaded database's build date so a stale one is visible at runtime,
# not only at build time; bump this argument in CI on a schedule.
ARG DBIP_VERSION=2026-09
# Downloaded in its own stage with a static curl image: doing it in the SDK
# stage means apt-get update on every cache miss, and that is the slowest and
# least reproducible part of the build (observed: it stalls, the download
# itself takes two seconds). gunzip is part of curlimages/curl's busybox.
FROM curlimages/curl:8.10.1 AS geoip
ARG DBIP_VERSION
RUN mkdir -p /geoip && \
    curl --fail --silent --show-error --location --retry 3 --retry-delay 2 \
      "https://download.db-ip.com/free/dbip-city-lite-${DBIP_VERSION}.mmdb.gz" \
      | gunzip > /geoip/GeoLite2-Country.mmdb && \
    ls -la /geoip/GeoLite2-Country.mmdb

FROM mcr.microsoft.com/dotnet/aspnet:${DOTNET_VERSION}-noble-chiseled AS runtime

# Chiseled ships a non-root `app` user (UID 1654) and no shell.
WORKDIR /app/api
COPY --from=build --chown=app:app /publish/api   /app/api
COPY --from=build --chown=app:app /publish/data  /app/data
COPY --from=geoip  --chown=app:app /geoip          /app/geoip

USER app:app

ENV ASPNETCORE_URLS=http://+:8080 \
    ASPNETCORE_FORWARDEDHEADERS_ENABLED=false \
    ConnectionStrings__OpenWaf="Data Source=/app/data/openwaf.db" \
    Database__Provider=sqlite \
    GEOIP_MAXMIND_DB_PATH=/app/geoip/GeoLite2-Country.mmdb \
    HEALTHCHECK_PORT=8080

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=10s \
    CMD ["dotnet", "/app/api/OpenWaf.Edge.dll", "--healthcheck"]

ENTRYPOINT ["dotnet", "/app/api/OpenWaf.Edge.dll"]
