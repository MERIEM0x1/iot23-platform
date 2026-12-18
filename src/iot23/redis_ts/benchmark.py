"""Benchmark: windowed counters in Redis vs MongoDB.

Usage::  python -m iot23.redis_ts.benchmark --scenario CTU-IoT-Malware-Capture-1-1 --events 200000

Measures, on the same events:
  1. write throughput   Redis process_batch   vs   MongoDB $inc upserts (same Python pre-aggregation per batch)
  2. read latency       Redis timeseries()    vs   MongoDB find() on the counters collection
  3. on-demand compute  MongoDB aggregation over the raw `flows` collection (what you pay without counters)

The MongoDB parts are skipped if MongoDB is not reachable. Results: data/processed/redis_benchmark.json.
Interpretation for the report: Redis wins on write rate and read latency for hot, small, time-bucketed
state; MongoDB keeps the durable raw flows and can answer any new question, at higher latency.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

from iot23 import config
from iot23.flows_io import iter_events
from iot23.redis_ts import counters
from iot23.redis_ts.counters import Config


def median_ms(fn, runs=5) -> float:
    ts = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        ts.append((time.perf_counter() - t0) * 1000)
    return round(statistics.median(ts), 2)


def mongo_counter_ops(events, window):
    from pymongo import UpdateOne
    agg = defaultdict(Counter)
    for e in events:
        b = int(e["ts"] // window) * window
        c = agg[(e["scenario"], b)]
        c["flows"] += 1
        c["bytes"] += (e.get("ob") or 0) + (e.get("rb") or 0)
        if e.get("label") == "Malicious":
            c["malicious"] += 1
        if e.get("proto"):
            c[f"protos.{e['proto']}"] += 1
    return [UpdateOne({"_id": f"{sc}:{b}"}, {"$inc": dict(c), "$setOnInsert": {"scenario": sc, "bucket": b}},
                      upsert=True) for (sc, b), c in agg.items()]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--events", type=int, default=200_000)
    ap.add_argument("--batch", type=int, default=1000)
    ap.add_argument("--window", type=int, default=60)
    ap.add_argument("--input", type=Path, default=config.PROCESSED_DIR)
    a = ap.parse_args(argv)

    events = list(iter_events("files", a.scenario, a.events, a.input))
    sc = a.scenario
    n = len(events)
    batches = [events[i:i + a.batch] for i in range(0, n, a.batch)]
    out = {"scenario": sc, "events": n, "batch": a.batch, "window": a.window}

    # ---- Redis
    r = counters.connect()
    r.ping()
    counters.reset(r, sc)
    cfg = Config(windows=(a.window,), detect=False)
    t0 = time.perf_counter()
    for b in batches:
        counters.process_batch(r, b, cfg)
    secs = time.perf_counter() - t0
    out["redis_write_events_per_sec"] = round(n / secs)
    out["redis_read_ms"] = median_ms(lambda: counters.timeseries(r, sc, a.window))
    out["buckets"] = len(counters.timeseries(r, sc, a.window, with_distinct_src=False))
    out["redis_used_memory_mb"] = round(r.info("memory")["used_memory"] / 1e6, 1)
    counters.reset(r, sc)

    # ---- MongoDB
    try:
        from pymongo import MongoClient
        db = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=2000)[config.MONGO_DB]
        db.command("ping")
        coll = db["bench_counters"]
        coll.drop()
        t0 = time.perf_counter()
        for b in batches:
            ops = mongo_counter_ops(b, a.window)
            if ops:
                coll.bulk_write(ops, ordered=False)
        secs = time.perf_counter() - t0
        out["mongo_write_events_per_sec"] = round(n / secs)
        out["mongo_counters_read_ms"] = median_ms(lambda: list(coll.find({"scenario": sc}).sort("bucket", 1)))
        coll.drop()
        from iot23.mongo.queries import flows_over_time
        if db["flows"].count_documents({"scenario": sc}, limit=1):
            out["mongo_aggregate_flows_ms"] = median_ms(
                lambda: list(db["flows"].aggregate(flows_over_time(scenario=sc, unit="minute"), allowDiskUse=True)), runs=3)
    except Exception as e:  # noqa: BLE001
        out["mongo"] = f"skipped: {type(e).__name__}"

    print(json.dumps(out, indent=2))
    (a.input / "redis_benchmark.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
