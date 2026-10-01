#!/usr/bin/env python3
"""2x2 decode matrix: thinking on/off x context tiny/35k, interleaved, min-of-N.
min = least-contaminated by the agent session sharing the single slot."""
import json, os, statistics, time, urllib.request
CH = os.environ.get("CODEX_HOME", os.path.expanduser("~/.codex"))
c = json.load(open(os.path.join(CH, "connection.json")))
B = c["url"].rstrip("/"); B = B[:-3] if B.endswith("/v1") else B
K = open(os.path.expanduser(c["key_file"])).read().strip()
H = {"Content-Type": "application/json", "Authorization": "Bearer " + K}
MODEL = json.load(urllib.request.urlopen(urllib.request.Request(B + "/v1/models", headers=H)))["data"][0]["id"]

def run(prompt, mx, think):
    p = {"model": MODEL, "messages": [{"role": "user", "content": prompt}], "max_tokens": mx,
         "temperature": 0.0, "stream": True, "stream_options": {"include_usage": True}, "timings": True}
    if not think: p["chat_template_kwargs"] = {"enable_thinking": False}
    t0 = time.perf_counter(); u = t = None; n = ttft = last = None; buf = b""
    for raw in urllib.request.urlopen(urllib.request.Request(B + "/v1/chat/completions", data=json.dumps(p).encode(), method="POST", headers=H), timeout=900):
        now = time.perf_counter() - t0; buf += raw
        while b"\n" in buf:
            ln, buf = buf.split(b"\n", 1); ln = ln.strip()
            if not ln.startswith(b"data:"): continue
            blob = ln[5:].strip()
            if blob in (b"", b"[DONE]"): continue
            try: o = json.loads(blob)
            except Exception: continue
            u = o.get("usage") or u; t = o.get("timings") or t
            for ch in o.get("choices", []):
                d = ch.get("delta") or {}; s = (d.get("content") or "") + (d.get("reasoning_content") or "")
                if s:
                    n = 0 if n is None else n + 1; ttft = now if ttft is None else ttft; last = now
    u, t = u or {}, t or {}
    return {"in": u.get("prompt_tokens"), "cached": (u.get("prompt_tokens_details") or {}).get("cached_tokens"),
            "out": u.get("completion_tokens"), "reason": (u.get("completion_tokens_details") or {}).get("reasoning_tokens"),
            "ttft": round(ttft, 3) if ttft else None, "total": round(time.perf_counter() - t0, 3),
            "srv_tps": round(t.get("predicted_per_second"), 1) if t else None,
            "cli_tps": round((n - 1) / (last - ttft), 1) if n and n > 1 and ttft is not None and last and last > ttft else None,
            "acc": round(100 * t["draft_n_accepted"] / t["draft_n"]) if t and t.get("draft_n") else None}

def filler(w, s):
    ws = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu".split()
    return " ".join([f"p{s}"] + [ws[(i + s * 7) % len(ws)] for i in range(w)])

Q = "List 60 animals, one per line."
BIG = filler(25000, 11) + "\n" + Q
run("warm", 32, False); run(BIG, 8, False)          # warm engine + seed the 35k prefix cache
cells = {"tiny/off": [], "tiny/on": [], "35k/off": [], "35k/on": []}
for r in range(4):
    for name, prompt, think in (("tiny/off", Q, False), ("tiny/on", Q, True), ("35k/off", BIG, False), ("35k/on", BIG, True)):
        x = run(prompt, 400, think); cells[name].append(x)
        print(f"  r{r+1} {name:<9} ctx={x['in']:>6} out={x['out']:>4} ttft={x['ttft']:>6} srv={x['srv_tps']:>6} cli={x['cli_tps']:>6} acc={x['acc']}%")
print("\n=== min-of-4 (uncontended) / median ===")
for name, rs in cells.items():
    f = lambda k: [r[k] for r in rs if isinstance(r.get(k), (int, float))]
    print(f"{name:<10} srv {min(f('srv_tps')):>6} / {round(statistics.median(f('srv_tps')),1):>6} t/s | "
          f"cli {min(f('cli_tps')):>6} / {round(statistics.median(f('cli_tps')),1):>6} t/s | "
          f"ttft {min(f('ttft')):>6}s | acc {round(statistics.median(f('acc')))}%")
json.dump(cells, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "bench_matrix.json"), "w"), indent=2)
