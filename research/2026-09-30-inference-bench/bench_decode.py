#!/usr/bin/env python3
"""Decode-only probe: warm vs cold GPU, short vs 35k context, thinking on/off."""
import json, os, statistics, time, urllib.request
CH = os.environ.get("CODEX_HOME", os.path.expanduser("~/.codex"))
c = json.load(open(os.path.join(CH, "connection.json")))
BASE = c["url"].rstrip("/")[:-3] if c["url"].rstrip("/").endswith("/v1") else c["url"].rstrip("/")
KEY = open(os.path.expanduser(c["key_file"])).read().strip()
MODEL = json.load(urllib.request.urlopen(urllib.request.Request(BASE + "/v1/models", headers={"Authorization": "Bearer " + KEY})))["data"][0]["id"]

def run(prompt, mx, think=True):
    p = {"model": MODEL, "messages": [{"role": "user", "content": prompt}], "max_tokens": mx,
         "temperature": 0.0, "stream": True, "stream_options": {"include_usage": True}, "timings": True}
    if not think:
        p["chat_template_kwargs"] = {"enable_thinking": False}
    busy = any(s.get("is_processing") for s in json.load(urllib.request.urlopen(urllib.request.Request(BASE + "/slots", headers={"Authorization": "Bearer " + KEY}))))
    r = urllib.request.Request(BASE + "/v1/chat/completions", data=json.dumps(p).encode(), method="POST",
                              headers={"Content-Type": "application/json", "Authorization": "Bearer " + KEY})
    t0 = time.perf_counter(); usage = tim = None; n = ttft = last = None; buf = b""
    for raw in urllib.request.urlopen(r, timeout=900):
        now = time.perf_counter() - t0; buf += raw
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1); line = line.strip()
            if not line.startswith(b"data:"): continue
            blob = line[5:].strip()
            if blob in (b"", b"[DONE]"): continue
            try: o = json.loads(blob)
            except Exception: continue
            usage = o.get("usage") or usage; tim = o.get("timings") or tim
            for ch in o.get("choices", []):
                d = ch.get("delta") or {}; piece = (d.get("content") or "") + (d.get("reasoning_content") or "")
                if piece:
                    n = 0 if n is None else n + 1
                    ttft = now if ttft is None else ttft; last = now
    u, t = usage or {}, tim or {}
    row = {"out": u.get("completion_tokens"), "in": u.get("prompt_tokens"), "cached": (u.get("prompt_tokens_details") or {}).get("cached_tokens"),
           "ttft_s": round(ttft, 3) if ttft else None, "total_s": round(time.perf_counter() - t0, 3),
           "decode_tps": round(t.get("predicted_per_second"), 1) if t else None,
           "client_tps": round((n - 1) / (last - ttft), 1) if n and n > 1 and ttft is not None and last and last > ttft else None,
           "draft_acc": round(100 * t["draft_n_accepted"] / t["draft_n"]) if t and t.get("draft_n") else None, "busy": busy}
    print(f"  {row['in']:>6} tok ctx | out={row['out']:>4} | ttft={row['ttft_s']:>6} | decode={row['decode_tps']:>6} t/s | client={row['client_tps']:>6} t/s | draft={row['draft_acc']}%" + ("  BUSY" if busy else ""))
    return row

def filler(w, s):
    ws = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu".split()
    return " ".join([f"p{s}"] + [ws[(i + s * 7) % len(ws)] for i in range(w)])

print("warm-up")
run("Warm up.", 32, False)
print("\nwarm back-to-back, tiny ctx, thinking off (4x300)")
warm = [run("List animals, one per line.", 300, False) for _ in range(4)]
print("\nthinking on, tiny ctx (2x400)")
th = [run("Explain why the sky is blue, in detail.", 400) for _ in range(2)]
print("\nbuild ~35k-token context, then decode on top of it (3x300)")
big = filler(25000, 9) + "\nReply OK."
run(big, 8)
ctx = [run(big + "\nNow list 40 animals, one per line.", 300, False) for _ in range(3)]
print("\nGPU idle 75s, then one request (cold-cache penalty)")
time.sleep(75)
cold = run("List 40 birds, one per line.", 300, False)
def m(rs, k):
    v = [r[k] for r in rs if isinstance(r.get(k), (int, float))]
    return round(statistics.median(v), 1) if v else None
print("\n=== summary (median) ===")
print(f"warm tiny-ctx decode      {m(warm,'decode_tps')} t/s server | {m(warm,'client_tps')} t/s client | ttft {m(warm,'ttft_s')}s")
print(f"thinking-on decode        {m(th,'decode_tps')} t/s server | {m(th,'client_tps')} t/s client | ttft {m(th,'ttft_s')}s")
print(f"35k-context decode        {m(ctx,'decode_tps')} t/s server | {m(ctx,'client_tps')} t/s client | ttft {m(ctx,'ttft_s')}s")
print(f"after 75s idle            decode {cold['decode_tps']} t/s | ttft {cold['ttft_s']}s")
json.dump({"warm": warm, "thinking": th, "ctx35k": ctx, "idle": cold}, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench_decode.json"), "w"), indent=2)
