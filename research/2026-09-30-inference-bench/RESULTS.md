# Inference speed test — 2026-09-30

Target: the server this Codex session is actually wired to (read from
`$CODEX_HOME/connection.json`, not hardcoded):

| | |
|---|---|
| backend | Strata (llama.cpp-family engine), managed, `http://192.168.1.196:8080` |
| model | `qwen3.8-flash-next-iq3_s` (Flash-Next GSQ-RCO IQ3_S), text+image in |
| context | 262 144 tok, **1 slot**, KV int8, speculative decoding on |
| host | remote RTX 5090 box over LAN; `/health` RTT 12–23 ms |

## 1. Synthetic probe (`bench_inference.py`)

Cold prefill (unique prompt each time, so no prefix cache):

| prompt tokens | prefill | TTFT |
|---|---|---|
| 4 226 | 3 970 t/s | 1.11 s |
| 13 949 | 3 881 t/s | 3.70 s |
| 34 778 | 4 095 t/s | 8.64 s |

Prefix cache: same 34 778-token prompt twice → 34 772 tokens cached,
**TTFT 8.6 s → 0.25 s**, total 8.7 s → 3.0 s.

## 2. Decode matrix (`bench_matrix.py`, 400 tok out, interleaved, min / median)

| condition | server t/s | client t/s (SSE) | TTFT | draft accepted |
|---|---|---|---|---|
| tiny ctx, thinking off | 34 / 59 | 23 / 39 | 0.15 s | 68 % |
| tiny ctx, thinking on | 54 / 78 | 53 / 78 | 0.34 s | 78 % |
| 35 k ctx, thinking off | 66 / 83 | 56 / 70 | 6.68 s | 74 % |
| 35 k ctx, thinking on | 52 / 79 | 52 / 79 | 6.75 s | 72 % |

Best single runs in the same session reached **178 t/s** (tiny ctx) and
**144 t/s** (35 k ctx). Highly repetitive output (counting, plain lists) with
83 % draft acceptance reached **163–197 t/s**; free-form prose sits at 50–90 t/s.
Thinking on/off is **not** the deciding variable — draft acceptance and output
repetitiveness are.

## 3. Real agent workload (26 completed requests, this session's bridge metrics)

Context grew 22 k → 60 k tokens over the session.

| metric | min | median | max |
|---|---|---|---|
| input tokens | 22 262 | 47 929 | 60 614 |
| output tokens | 85 | 493 | 3 838 |
| TTFT | 0.8 s | 9.6 s | 151.3 s* |
| cold prefill | — | 4 928 t/s | 5 796 t/s |
| decode | 26.8 t/s | 47.2 t/s | 128.4 t/s |
| draft accepted | 57 % | 67 % | 84 % |

Cached-prefix requests (the normal case while iterating in one session) start in
**1.0–3.6 s**; a cold 50–60 k-token prompt costs **10–19 s** before the first token.

\* the 151 s TTFT outlier is my own session queued behind a benchmark request — see caveats.

## Caveats

* **One slot, shared with the agent.** Every benchmark request competes with this
  session's own requests, and each of my turns re-prefills a 35–60 k-token
  conversation. That is what produced the 12–36 t/s readings in the first pass.
  `bench_matrix.py` interleaves conditions and reports min-of-4 as the
  uncontended figure; treat medians as "with contention".
* Reasoning/`reasoning_content` deltas are counted as generated tokens — the
  model thinks by default, so `out` includes thinking.
* Server-side `predicted_per_second` is consistently a bit above the client-side
  SSE rate (chunking + LAN); the client number is what a human perceives.

## Verdict

Usable and fast for a 27B IQ3_S at 262 k context: **~5 k tok/s prefill**,
**~50–90 tok/s decode typical**, up to **~180 tok/s** on repetitive output,
**sub-second TTFT whenever the prefix cache hits**. The weak point is cold
long-context starts: at 50–60 k tokens uncached you wait 10–19 s for token one,
so keeping the session warm (avoiding auto-compaction / model switches mid-task)
matters more than raw decode speed.

## Re-run

```sh
python3 bench_inference.py   # prefill + cache + decode sweep (~3 min)
python3 bench_matrix.py      # 2x2 decode matrix, interleaved (~3 min)
```
Both read endpoint/key from `$CODEX_HOME/connection.json` and write
`bench_*.json` / `bench_*.log` next to the script. Run them from a session that
is **not** doing other work, or the single slot will contaminate the numbers.
