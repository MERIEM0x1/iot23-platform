"""Benchmark: the same queries with and without secondary indexes.

Usage::  python -m iot23.mongo.benchmark [--runs 5]

Picks realistic filter values from the data itself, drops every secondary index,
times each query (median of N runs), rebuilds the indexes, times again, and reports
the winning plan and documents examined from ``explain``. Results go to
``data/processed/mongo_benchmark.json`` for the report.

Caveat for the report: the first run after an index build or restart can hit a cold
cache; the median over several runs reduces but does not remove this effect.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from datetime import timedelta

from pymongo import MongoClient

from iot23 import config
from iot23.mongo import schema

CAP = 50_000  # cap returned docs so we measure the lookup, not the network


def _rare(coll, group_id, lo=5, hi=2000):
    """A value whose document count is between lo and hi (selective: forces a real scan without an index)."""
    pipe = [{"$group": {"_id": group_id, "n": {"$sum": 1}}}, {"$match": {"n": {"$gte": lo, "$lte": hi}}},
            {"$sort": {"n": -1}}, {"$limit": 1}]
    r = list(coll.aggregate(pipe, allowDiskUse=True))
    return (r[0]["_id"], r[0]["n"]) if r else (None, 0)


def build_queries(coll) -> dict[str, dict]:
    """Selective queries (a few to a few thousand matches) plus one deliberately NON-selective query.

    A query matching hundreds of thousands of documents and capped at CAP results stops after CAP matches even
    without an index, so it cannot show the benefit of an index. Selective values force a full collection scan
    when no index exists, which is the realistic case for 'find this host / this attack / this window'.
    """
    first = coll.find_one({"is_malicious": True}) or coll.find_one()
    if first is None:
        raise SystemExit("flows collection is empty - run `make mongo` first")
    t0 = first["ts"]
    q = {}
    ip, _ = _rare(coll, "$src.ip")
    if ip:
        q["by_src_ip (selective)"] = {"src.ip": ip}
    q["by_src_ip (hot host, non-selective)"] = {"src.ip": first["src"]["ip"]}
    q["by_scenario_1h_window"] = {"scenario": first["scenario"], "ts": {"$gte": t0, "$lt": t0 + timedelta(hours=1)}}
    q["by_global_10min_window"] = {"ts": {"$gte": t0, "$lt": t0 + timedelta(minutes=10)}}
    atk, _ = _rare(coll, "$attack_type", lo=1, hi=5000)
    if atk:
        q["by_rare_attack_type"] = {"label": "Malicious", "attack_type": atk}
    pp, _ = _rare(coll, {"proto": "$proto", "port": "$dst.port"}, lo=5, hi=5000)
    if pp:
        q["by_rare_proto_dst_port"] = {"proto": pp["proto"], "dst.port": pp["port"]}
    return q


def plan_info(plan: dict) -> list[str]:
    stages, node = [], plan
    while isinstance(node, dict):
        if "stage" in node:
            stages.append(node["stage"])
        node = node.get("inputStage") or (node.get("inputStages") or [None])[0]
    return stages


def measure(coll, flt: dict, runs: int) -> dict:
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        n = sum(1 for _ in coll.find(flt, {"_id": 1}).limit(CAP))
        times.append(time.perf_counter() - t0)
    ex = coll.find(flt, {"_id": 1}).limit(CAP).explain()
    stats = ex.get("executionStats", {})
    plan = ex.get("queryPlanner", {}).get("winningPlan", {})
    return {"returned": n, "capped": n >= CAP, "median_ms": round(statistics.median(times) * 1000, 2),
            "docs_examined": stats.get("totalDocsExamined"), "keys_examined": stats.get("totalKeysExamined"),
            "plan": "/".join(plan_info(plan))}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", type=int, default=5)
    a = ap.parse_args(argv)
    db = MongoClient(config.MONGO_URI)[config.MONGO_DB]
    coll = db[schema.FLOWS]
    queries = build_queries(coll)

    dropped = schema.drop_secondary_indexes(db)
    without = {n: measure(coll, f, a.runs) for n, f in queries.items()}
    build = schema.create_indexes(db)
    with_ix = {n: measure(coll, f, a.runs) for n, f in queries.items()}

    print(f"{'query':38s} {'matches':>8s} {'no index ms':>12s} {'indexed ms':>11s} {'speedup':>8s}  plan (indexed)")
    rows = []
    for n in queries:
        a_, b_ = without[n], with_ix[n]
        sp = a_["median_ms"] / b_["median_ms"] if b_["median_ms"] else float("inf")
        shown = f"{b_['returned']}{'+' if b_['capped'] else ''}"
        print(f"{n:38s} {shown:>8s} {a_['median_ms']:12.1f} {b_['median_ms']:11.1f} {sp:7.1f}x  {b_['plan']}")
        rows.append({"query": n, "filter": queries[n], "without_index": a_, "with_index": b_, "speedup": round(sp, 1)})
    out = config.PROCESSED_DIR / "mongo_benchmark.json"
    out.write_text(json.dumps({"dropped_indexes": dropped, "index_build_seconds": build, "runs": a.runs,
                               "results": rows}, indent=2, default=str), encoding="utf-8")
    print("Index build seconds:", build, "\nSaved:", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
