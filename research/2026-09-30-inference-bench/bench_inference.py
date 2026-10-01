#!/usr/bin/env python3
"""Inference speed probe for the local Strata/llama.cpp server behind codex-qwen.

Reads endpoint + key from $CODEX_HOME/connection.json, so it always measures the
server the CLI is actually talking to. Stdlib only.

Per run it reports:
  ttft     time to first token (reasoning tokens count as tokens - the model thinks)
  prefill  server-side prompt-eval tok/s (cold prefix vs cached prefix)
  decode   server-side generation tok/s AND client-side observed tok/s over SSE
  draft    speculative-decoding drafts issued / accepted
  queue    slot state sampled just before the request, to spot contention
"""
import json
import os
import statistics
import sys
import time
import urllib.request

CODEX_HOME = os.environ.get("CODEX_HOME", os.path.expanduser("~/.codex"))
MODEL = None


def target():
    with open(os.path.join(CODEX_HOME, "connection.json")) as fh:
        conn = json.load(fh)
    base = conn["url"].rstrip("/")
    if base.endswith("/v1"):
        base = base[:-3]
    key = open(os.path.expanduser(conn["key_file"])).read().strip() if conn.get("key_file") else None
    return base, key, conn


def get(base, key, path):
    req = urllib.request.Request(base + path)
    if key:
        req.add_header("Authorization", "Bearer " + key)
    return json.loads(urllib.request.urlopen(req, timeout=30).read().decode())


def stream_chat(base, key, prompt, max_tokens, thinking=True):
    payload = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
        "temperature": 0.0,
        "stream": True,
        "stream_options": {"include_usage": True},
        "timings": True,
    }
    if not thinking:
        payload["chat_template_kwargs"] = {"enable_thinking": False}
    body = json.dumps(payload).encode()
    req = urllib.request.Request(base + "/v1/chat/completions", data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    if key:
        req.add_header("Authorization", "Bearer " + key)
    t0 = time.perf_counter()
    resp = urllib.request.urlopen(req, timeout=900)
    tfb = time.perf_counter() - t0
    usage = timings = None
    toks = first_tok = last_tok = None
    buf = b""
    for raw in resp:
        now = time.perf_counter() - t0
        buf += raw
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            line = line.strip()
            if not line.startswith(b"data:"):
                continue                      # SSE comments (": keep-alive") land here too
            blob = line[5:].strip()
            if blob in (b"", b"[DONE]"):
                continue
            try:
                obj = json.loads(blob)
            except json.JSONDecodeError:
                continue
            usage = obj.get("usage") or usage
            timings = obj.get("timings") or timings
            for ch in obj.get("choices", []):
                d = ch.get("delta") or {}
                piece = (d.get("content") or "") + (d.get("reasoning_content") or "")
                if piece:
                    toks = 0 if toks is None else toks
                    toks += 1
                    if first_tok is None:
                        first_tok = now
                    last_tok = now
    total = time.perf_counter() - t0
    return tfb, total, toks, first_tok, last_tok, usage, timings


def probe(base, key, label, prompt, max_tokens, thinking=True):
    busy = any(s.get("is_processing") for s in get(base, key, "/slots"))
    tfb, total, toks, ttft, last, usage, tim = stream_chat(base, key, prompt, max_tokens, thinking)
    u, t = usage or {}, tim or {}
    row = {
        "label": label,
        "slot_busy_before": busy,
        "ttfb_s": round(tfb, 3),
        "ttft_s": round(ttft, 3) if ttft is not None else None,
        "total_s": round(total, 3),
        "in": u.get("prompt_tokens"),
        "cached": (u.get("prompt_tokens_details") or {}).get("cached_tokens"),
        "out": u.get("completion_tokens"),
        "reasoning": (u.get("completion_tokens_details") or {}).get("reasoning_tokens"),
        "sse_tokens": toks,
        "prefill_tps": round(t.get("prompt_per_second"), 1) if t.get("prompt_per_second") else None,
        "decode_tps": round(t.get("predicted_per_second"), 1) if t.get("predicted_per_second") else None,
        "client_tps": round((toks - 1) / (last - ttft), 1) if toks and toks > 1 and ttft is not None and last and last > ttft else None,
        "e2e_tps": round((u.get("completion_tokens", 0) + u.get("prompt_tokens", 0)) / total, 1) if total else None,
        "draft": t.get("draft_n"),
        "draft_ok": t.get("draft_n_accepted"),
    }
    acc = 100.0 * row["draft_ok"] / row["draft"] if row.get("draft") else None
    print(f"  {label:<16} in={str(row['in']):<6} cached={str(row['cached']):<6} out={str(row['out']):<5} "
          f"ttft={str(row['ttft_s']):<7} total={str(row['total_s']):<7} "
          f"prefill={str(row['prefill_tps']):<8} decode={str(row['decode_tps']):<7} "
          f"client={str(row['client_tps']):<7}" + (f" draft_acc={acc:.0f}%" if acc else "")
          + ("  [slot was busy]" if busy else ""))
    return row


def filler(n_words, salt):
    words = ("alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike "
             "november oscar papa quebec romeo sierra tango uniform victor whiskey xray "
             "yankee zulu one two three four five six seven eight nine zero").split()
    return " ".join([f"probe{salt}"] + [words[(i + salt * 7) % len(words)] for i in range(n_words)])


def med(rows, k):
    vals = [r[k] for r in rows if isinstance(r.get(k), (int, float))]
    return round(statistics.median(vals), 1) if vals else None


def main():
    global MODEL
    base, key, conn = target()
    models = get(base, key, "/v1/models")["data"]
    MODEL = models[0]["id"]
    props = get(base, key, "/props")
    print(f"target  {base}  backend={conn.get('backend')}  managed={conn.get('managed')}")
    print(f"model   {MODEL}  n_ctx={models[0].get('meta', {}).get('n_ctx')}  "
          f"slots={props.get('total_slots')}  modalities={models[0].get('architecture', {}).get('input_modalities')}")
    lat = []
    for _ in range(5):
        t0 = time.perf_counter()
        get(base, key, "/health")
        lat.append((time.perf_counter() - t0) * 1000)
    print(f"network /health rtt min={min(lat):.1f} median={statistics.median(lat):.1f} max={max(lat):.1f} ms")
    print(f"note    thinking/reasoning is ON by default, so 'out' includes reasoning tokens\n")

    get(base, key, "/health")
    stream_chat(base, key, "Warm up.", 16)

    print("decode, thinking on (3 reps x 512 tok out)")
    dec = [probe(base, key, f"decode-512-{i+1}", "List every fruit you can think of, one per line.", 512) for i in range(3)]
    print("\nlong decode (1500 tok out)")
    lng = probe(base, key, "decode-1500", "Count from 1 to 2000, one number per line, nothing else.", 1500)
    print("\ndecode, thinking off (3 reps x 512 tok out)")
    nothink = [probe(base, key, f"nothink-512-{i+1}", "List every vegetable you can think of, one per line.", 512, thinking=False) for i in range(3)]

    print("\ncold prefill (unique prompt, 8 tok out)")
    pre = [probe(base, key, f"cold-{w}w", filler(w, s) + "\nReply OK.", 8) for w, s in ((3000, 1), (10000, 2), (25000, 3))]

    print("\nprefix cache (identical 25000-word prompt twice)")
    big = filler(25000, 4) + "\nReply OK."
    c1 = probe(base, key, "cache-miss", big, 8)
    c2 = probe(base, key, "cache-hit", big, 8)

    rows = dec + [lng] + nothink + pre + [c1, c2]
    print("\n=== summary ===")
    print(f"decode 512 (thinking on)   median {med(dec, 'decode_tps')} t/s server | {med(dec, 'client_tps')} t/s client")
    print(f"decode 1500                {lng['decode_tps']} t/s over {lng['out']} tokens")
    print(f"decode 512 (thinking off)  median {med(nothink, 'decode_tps')} t/s server | {med(nothink, 'client_tps')} t/s client")
    print(f"ttft (short prompt)        median {med(dec, 'ttft_s')} s")
    for r in pre:
        print(f"cold prefill {r['in']:>6} tok  {r['prefill_tps']:>8} t/s   ttft {r['ttft_s']}s")
    print(f"prefill 30k cached         {c1['in']} tok in {c1['total_s']}s cold -> {c2['total_s']}s warm "
          f"({round(c1['total_s'] / c2['total_s'], 1)}x), ttft {c1['ttft_s']}s -> {c2['ttft_s']}s")
    acc = [r["draft_ok"] / r["draft"] for r in rows if r.get("draft")]
    print(f"draft acceptance           median {100 * statistics.median(acc):.0f}%  (range {100*min(acc):.0f}-{100*max(acc):.0f}%)")
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench_inference.json")
    json.dump({"model": MODEL, "base": base, "runs": rows}, open(out, "w"), indent=2)
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
