"""Event-time counters, top-N rankings, distinct counts and fan-out alerts in Redis.

Key layout (every key of a scenario starts with ``iot23:<scenario>:`` so it can be reset in one scan)::

    iot23:<sc>:cnt:<win>:<bucket>        HASH   flows, malicious, bytes, proto:<p>, atk:<attack>
    iot23:<sc>:buckets:<win>             ZSET   bucket start (epoch s) -> bucket start; ordered time index
    iot23:<sc>:hll:src:<win>:<bucket>    HLL    distinct source hosts in the window
    iot23:<sc>:top:{src,dst,attackers,malports}   ZSET  rankings (score = flows)
    iot23:<sc>:fan:<win>:<bucket>:<src>  HLL    distinct destinations of one source in one window (TTL)
    iot23:<sc>:alertflag:<bucket>:<src>  STRING "alert already raised" (SET NX, TTL)
    iot23:<sc>:alerts                    STREAM fan-out alerts
    iot23:<sc>:meta                      HASH   events processed

"Event time" means buckets come from the flow's own timestamp, not from the wall clock, so
replaying a 2018 capture produces the same counters as processing it live.

Performance: a batch of events is first aggregated in Python, then written with one command per
distinct key (not per event) in a non-transactional pipeline.
"""
from __future__ import annotations

import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field

import redis

from iot23 import config

P = "iot23"


@dataclass
class Config:
    windows: tuple[int, ...] = (60, 3600)   # bucket sizes in seconds; windows[0] also drives fan-out detection
    fan_threshold: int = 50                 # distinct destinations of one source in one window
    fan_ttl: int = 900                      # seconds (wall clock) detection state is kept
    ttl: int = 0                            # seconds before counters expire (0 = keep)
    top_n: int = 20_000                     # trim top-N sorted sets above 2*top_n members
    alerts_maxlen: int = 10_000
    detect: bool = True


def connect(**kw) -> redis.Redis:
    return redis.Redis(host=config.REDIS_HOST, port=config.REDIS_PORT, db=config.REDIS_DB,
                       decode_responses=True, **kw)


# ----------------------------------------------------------------- key helpers
def k_cnt(sc, win, b): return f"{P}:{sc}:cnt:{win}:{b}"
def k_buckets(sc, win): return f"{P}:{sc}:buckets:{win}"
def k_hll(sc, win, b): return f"{P}:{sc}:hll:src:{win}:{b}"
def k_top(sc, kind): return f"{P}:{sc}:top:{kind}"
def k_fan(sc, win, b, src): return f"{P}:{sc}:fan:{win}:{b}:{src}"
def k_flag(sc, b, src): return f"{P}:{sc}:alertflag:{b}:{src}"
def k_alerts(sc): return f"{P}:{sc}:alerts"
def k_meta(sc): return f"{P}:{sc}:meta"
def k_stream(sc): return f"{P}:{sc}:stream"


def process_batch(r: redis.Redis, events: list[dict], cfg: Config | None = None) -> dict:
    """Apply a batch of flow events. Returns {"events": n, "alerts": [alert dicts]}."""
    cfg = cfg or Config()
    if not events:
        return {"events": 0, "alerts": []}

    counts: dict[tuple, Counter] = defaultdict(Counter)       # (sc, win, bucket) -> field -> n
    hlls: dict[str, set] = defaultdict(set)
    tops: dict[str, Counter] = defaultdict(Counter)
    fans: dict[tuple, set] = defaultdict(set)                 # (sc, bucket, src) -> dsts
    per_sc = Counter()
    win0 = cfg.windows[0]

    for ev in events:
        sc, ts = ev["scenario"], ev["ts"]
        mal = ev.get("label") == "Malicious"
        proto, attack, src, dst, port = ev.get("proto"), ev.get("attack"), ev["src"], ev["dst"], ev.get("port")
        per_sc[sc] += 1
        for win in cfg.windows:
            b = int(ts // win) * win
            c = counts[(sc, win, b)]
            c["flows"] += 1
            c["bytes"] += (ev.get("ob") or 0) + (ev.get("rb") or 0)
            if proto:
                c[f"proto:{proto}"] += 1
            if mal:
                c["malicious"] += 1
                if attack:
                    c[f"atk:{attack}"] += 1
            hlls[k_hll(sc, win, b)].add(src)
        tops[k_top(sc, "src")][src] += 1
        tops[k_top(sc, "dst")][dst] += 1
        if mal:
            tops[k_top(sc, "attackers")][src] += 1
            if port is not None:
                tops[k_top(sc, "malports")][f"{proto}/{port}"] += 1
        if cfg.detect:
            fans[(sc, int(ts // win0) * win0, src)].add(dst)

    pipe = r.pipeline(transaction=False)
    for (sc, win, b), c in counts.items():
        key = k_cnt(sc, win, b)
        for f, n in c.items():
            pipe.hincrby(key, f, n)
        pipe.zadd(k_buckets(sc, win), {str(b): b}, nx=True)
        if cfg.ttl:
            pipe.expire(key, cfg.ttl)
    for key, members in hlls.items():
        pipe.pfadd(key, *members)
        if cfg.ttl:
            pipe.expire(key, cfg.ttl)
    for key, c in tops.items():
        for m, n in c.items():
            pipe.zincrby(key, n, m)
    fan_keys = []
    for (sc, b, src), dsts in fans.items():
        key = k_fan(sc, win0, b, src)
        pipe.pfadd(key, *dsts)
        pipe.expire(key, cfg.fan_ttl)
        fan_keys.append((sc, b, src, key))
    for sc, n in per_sc.items():
        pipe.hincrby(k_meta(sc), "events", n)
    pipe.execute()

    # second round trip: distinct counts for the touched fan-out keys + trimming of big rankings
    alerts = []
    pipe = r.pipeline(transaction=False)
    for *_, key in fan_keys:
        pipe.pfcount(key)
    big = [k for k in tops if k.endswith((":top:src", ":top:dst"))]
    for k in big:
        pipe.zcard(k)
    res = pipe.execute()
    cards, sizes = res[:len(fan_keys)], res[len(fan_keys):]
    hot = [(fk, n) for fk, n in zip(fan_keys, cards) if n >= cfg.fan_threshold]
    if hot:
        pipe = r.pipeline(transaction=False)
        for (sc, b, src, _), n in hot:
            pipe.set(k_flag(sc, b, src), 1, nx=True, ex=cfg.fan_ttl * 2)
        flags = pipe.execute()
        pipe = r.pipeline(transaction=False)
        for ((sc, b, src, _), n), first in zip(hot, flags):
            if first:
                alert = {"scenario": sc, "src": src, "window": win0, "bucket": b,
                         "distinct_dsts": n, "detected_at": time.time()}
                alerts.append(alert)
                pipe.xadd(k_alerts(sc), {k: str(v) for k, v in alert.items()},
                          maxlen=cfg.alerts_maxlen, approximate=True)
        pipe.execute()
    trim = [k for k, n in zip(big, sizes) if n > 2 * cfg.top_n]
    if trim:
        pipe = r.pipeline(transaction=False)
        for k in trim:
            pipe.zremrangebyrank(k, 0, -(cfg.top_n + 1))
        pipe.execute()
    return {"events": len(events), "alerts": alerts}


# ----------------------------------------------------------------- read API (dashboard / report)
def timeseries(r: redis.Redis, scenario: str, window: int = 60, start: int | None = None,
               end: int | None = None, with_distinct_src: bool = True) -> list[dict]:
    lo = "-inf" if start is None else start
    hi = "+inf" if end is None else end
    buckets = [int(b) for b in r.zrangebyscore(k_buckets(scenario, window), lo, hi)]
    pipe = r.pipeline(transaction=False)
    for b in buckets:
        pipe.hgetall(k_cnt(scenario, window, b))
        if with_distinct_src:
            pipe.pfcount(k_hll(scenario, window, b))
    res = pipe.execute()
    step = 2 if with_distinct_src else 1
    out = []
    for i, b in enumerate(buckets):
        h = res[i * step]
        row = {"bucket": b, "flows": int(h.get("flows", 0)), "malicious": int(h.get("malicious", 0)),
               "bytes": int(h.get("bytes", 0))}
        row["benign"] = row["flows"] - row["malicious"]
        row["protos"] = {k[6:]: int(v) for k, v in h.items() if k.startswith("proto:")}
        row["attacks"] = {k[4:]: int(v) for k, v in h.items() if k.startswith("atk:")}
        if with_distinct_src:
            row["distinct_src"] = res[i * step + 1]
        out.append(row)
    return out


def top(r: redis.Redis, scenario: str, kind: str, n: int = 10) -> list[tuple[str, int]]:
    return [(m, int(s)) for m, s in r.zrevrange(k_top(scenario, kind), 0, n - 1, withscores=True)]


def get_alerts(r: redis.Redis, scenario: str, count: int = 100) -> list[dict]:
    return [dict(f, id=i) for i, f in r.xrange(k_alerts(scenario), count=count)]


def reset(r: redis.Redis, scenario: str) -> int:
    """Delete every key of a scenario (counters, rankings, streams)."""
    n = 0
    batch = []
    for key in r.scan_iter(match=f"{P}:{scenario}:*", count=1000):
        batch.append(key)
        if len(batch) >= 1000:
            n += r.unlink(*batch)
            batch = []
    if batch:
        n += r.unlink(*batch)
    return n
