# Two edges, one database: what actually happens

Measured 2026-10-01 on the deployable image (`openwaf:multi`, built from this
repo's Dockerfile) against the provider production uses — PostgreSQL 18 — not
the SQLite default the tests run on. Two `edge` containers, one shared database
(`block_entries`, `allow_entries`, `country_rules`, `policy_settings`), one
nginx upstream, `TrustProxyHeaders=true` so both edges derive the same source
key, `Mode=Enforce`, `StreakThreshold=3`.

Reproduce: `./run.sh` (M1–M5), `./run2.sh` (D1, D1b), `./run3.sh` (D3). Each
builds the image, starts the stack, measures and tears it down; `run.sh` writes
`results.json` next to itself.

## The numbers

| # | What was measured | Result |
|---|---|---|
| M1 | Two processes boot against an empty database at the same time | 1 row in `__EFMigrationsHistory`, 7 tables, 0 error-looking log lines. The migration race is not a problem: one migrates, the other waits. |
| D1 | 4 refusals from one source, split 2+2 across the edges, threshold 3 | **No ban anywhere; `engineBans` in the shared database: 0.** One edge seeing the same 4 requests bans at the third. |
| D1b | Same source, 3 more refusals to edge-a alone | edge-a answers 403; edge-b answers 403 about 2 s later — its snapshot was already past the TTL, so its next request triggered the refresh. |
| D3 | edge-b serving a steady ~36 req/s of upstream 200s from one source; edge-a writes an operator block at t0 | **edge-b started enforcing 23.7 s after the write.** The bound is the snapshot TTL: 30 s, hardcoded. |
| M4a | The three queries a snapshot refresh runs, at 2000 blocks + 2000 allow + 200 country rules | 1.6 ms + 1.0 ms + 0.5 ms, timed by `psql \timing`. Database side only — EF materialisation is not in this number. |
| M4b | Request path with that snapshot loaded, 200 × `/healthz` through edge-b | p50 1.85 ms, p95 3.30 ms, max 4.50 ms. |
| M4c | Propagation of an operator block at that size, edge-b idle | 1.7 s. |
| M5 | Observations written by both edges | one row per source key; the shared table does not double-count a source both edges saw. |

## What the numbers say

1. **The streak is the multi-instance problem, and it is not a lag — it is a
   silent threshold change.** D1 is decisive: four refusals from one address,
   two per edge, threshold 3, zero bans in the shared database. Round-robin
   over N instances multiplies the effective threshold by N, and nothing in the
   operator console says so. An operator who scales the edge horizontally
   weakens the one defence the project exists to provide, without touching a
   setting.
2. **Block propagation is TTL-bound, and the TTL is not operator-tunable.**
   D3: 23.7 s under continuous traffic. `EdgeStateStore.RefreshTtl` is a
   property initialised to 30 s with no configuration binding anywhere in the
   tree, so "shorten the TTL" is currently a rebuild, not a deployment change.
   On an idle edge the same propagation is 1.7 s (M4c) because the next request
   triggers the refresh — which is why a cold-start measurement understates it
   by more than an order of magnitude.
3. **The refresh is not the cost.** At 2000 blocks the queries are ~3 ms total
   (M4a) and the request path is unchanged (M4b). The cost of multi-instance
   correctness is not CPU or database; it is the round trip a shared streak
   store would put on a path whose measured p95 is 3.3 ms.
4. **Sharing the block list already works** with no new machinery — M1, M4c and
   D1b are all the shared database converging on its own. Policy is shared the
   same way: the `PUT /admin-api/policy` in run2.sh was visible on the other
   edge within one TTL, so the environment block in compose is a fallback, not
   a per-instance setting.

## The decision this feeds (OPEN-12)

- **(a) one instance per edge, documented** — free, and the measurement says it
  is the honest default for the deployments this project targets.
- **(b) shorten the TTL** — cheap at this data size, but it needs the TTL to
  become configuration first, and it fixes propagation only; D1 survives it.
- **(c) a shared streak store** — the only option that fixes D1, and it buys
  exactness with a network round trip on the request path. Take it when the
  threshold has to be exact behind a load balancer, not before.

## Caveats, stated plainly

- The M4a timings are database-side only. The end-to-end refresh cost was never
  measured directly; only its absence from the request path (M4b) and its
  effect on propagation (M4c) were.
- D3 is one run, one source, one upstream. 23.7 s is one sample of a wait
  bounded by 30 s, not a fitted distribution.
- `run2.sh`'s D2 is kept because its failure is instructive: the looper hit
  `/probe`, which is a refusal, so it banned its own source within a second and
  reported a negative propagation time. D3 in `run3.sh` is the corrected
  version, with the looper hitting a path the upstream answers with 200.
