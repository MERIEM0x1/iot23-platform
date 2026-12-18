"""Aggregation pipelines over the ``flows`` collection (MongoDB 7).

Usage::

    python -m iot23.mongo.queries list
    python -m iot23.mongo.queries run class_balance
    python -m iot23.mongo.queries run top_talkers --scenario CTU-IoT-Malware-Capture-1-1 --limit 10
    python -m iot23.mongo.queries run flows_over_time --unit minute --scenario CTU-IoT-Malware-Capture-1-1
    python -m iot23.mongo.queries run scan_candidates --min-hosts 20

Every query is a function ``name(**params) -> pipeline`` so the dashboard and the
benchmark can reuse them. Pipelines that group over many keys use allowDiskUse.
"""
from __future__ import annotations

import argparse
import json
import sys
import time

from pymongo import MongoClient

from iot23 import config
from iot23.mongo.schema import FLOWS


def _match(scenario=None, **extra) -> list[dict]:
    m = {k: v for k, v in extra.items() if v is not None}
    if scenario:
        m["scenario"] = scenario
    return [{"$match": m}] if m else []


def _mal(x="$is_malicious"):
    return {"$sum": {"$cond": [x, 1, 0]}}


def class_balance(scenario=None, **_):
    """Benign vs malicious flows per scenario, with the malicious share."""
    return _match(scenario) + [
        {"$group": {"_id": {"s": "$scenario", "l": "$label"}, "n": {"$sum": 1}}},
        {"$group": {"_id": "$_id.s", "total": {"$sum": "$n"},
                    "by_label": {"$push": {"label": "$_id.l", "n": "$n"}}}},
        {"$sort": {"_id": 1}},
    ]


def top_talkers(scenario=None, limit=10, **_):
    """Source hosts ranked by number of flows, with bytes sent/received and malicious flows."""
    return _match(scenario) + [
        {"$group": {"_id": "$src.ip", "flows": {"$sum": 1},
                    "bytes_sent": {"$sum": "$orig.bytes"}, "bytes_recv": {"$sum": "$resp.bytes"},
                    "malicious_flows": _mal(), "dst_ports": {"$addToSet": "$dst.port"}}},
        {"$project": {"flows": 1, "bytes_sent": 1, "bytes_recv": 1, "malicious_flows": 1,
                      "distinct_dst_ports": {"$size": "$dst_ports"}}},
        {"$sort": {"flows": -1}}, {"$limit": int(limit)},
    ]


def attacks_per_protocol(scenario=None, **_):
    """Malicious flows by protocol and attack type."""
    return _match(scenario, is_malicious=True) + [
        {"$group": {"_id": {"proto": "$proto", "attack": {"$ifNull": ["$attack_type", "unlabeled"]}},
                    "flows": {"$sum": 1}}},
        {"$sort": {"flows": -1}},
    ]


def flows_over_time(scenario=None, unit="hour", **_):
    """Flows per time bucket (minute/hour/day), split benign / malicious."""
    return _match(scenario) + [
        {"$group": {"_id": {"$dateTrunc": {"date": "$ts", "unit": unit}},
                    "flows": {"$sum": 1}, "malicious": _mal()}},
        {"$addFields": {"benign": {"$subtract": ["$flows", "$malicious"]}}},
        {"$sort": {"_id": 1}},
    ]


def top_dst_ports_malicious(scenario=None, limit=15, **_):
    """Destination ports most targeted by malicious flows."""
    return _match(scenario, is_malicious=True) + [
        {"$group": {"_id": {"proto": "$proto", "port": "$dst.port"}, "flows": {"$sum": 1}}},
        {"$sort": {"flows": -1}}, {"$limit": int(limit)},
    ]


def conn_state_by_label(scenario=None, **_):
    """Zeek connection states (S0, SF, REJ, ...) per label: failed handshakes are a classic scan signal."""
    return _match(scenario) + [
        {"$group": {"_id": {"label": "$label", "state": {"$ifNull": ["$conn_state", "unknown"]}},
                    "flows": {"$sum": 1}}},
        {"$sort": {"_id.label": 1, "flows": -1}},
    ]


def traffic_stats_by_label(scenario=None, **_):
    """Duration and size profile per label (mean + approximate median / p95)."""
    pct = lambda f: {"$percentile": {"input": f, "p": [0.5, 0.95], "method": "approximate"}}
    return _match(scenario) + [
        {"$group": {"_id": "$label", "flows": {"$sum": 1},
                    "avg_duration": {"$avg": "$duration"}, "duration_p50_p95": pct("$duration"),
                    "avg_orig_bytes": {"$avg": "$orig.bytes"}, "orig_bytes_p50_p95": pct("$orig.bytes"),
                    "avg_resp_bytes": {"$avg": "$resp.bytes"}, "avg_orig_pkts": {"$avg": "$orig.pkts"}}},
    ]


def attack_type_profile(scenario=None, **_):
    """Per attack type: volume, mean duration/bytes, number of distinct sources."""
    return _match(scenario, is_malicious=True) + [
        {"$group": {"_id": {"$ifNull": ["$attack_type", "unlabeled"]}, "flows": {"$sum": 1},
                    "avg_duration": {"$avg": "$duration"}, "avg_orig_bytes": {"$avg": "$orig.bytes"},
                    "sources": {"$addToSet": "$src.ip"}}},
        {"$project": {"flows": 1, "avg_duration": 1, "avg_orig_bytes": 1,
                      "distinct_sources": {"$size": "$sources"}}},
        {"$sort": {"flows": -1}},
    ]


def malicious_ratio_per_host(scenario=None, limit=15, min_flows=100, **_):
    """Hosts with the highest share of malicious flows (infected devices / attackers)."""
    return _match(scenario) + [
        {"$group": {"_id": "$src.ip", "flows": {"$sum": 1}, "malicious": _mal()}},
        {"$match": {"flows": {"$gte": int(min_flows)}, "malicious": {"$gt": 0}}},
        {"$addFields": {"malicious_ratio": {"$divide": ["$malicious", "$flows"]}}},
        {"$sort": {"malicious_ratio": -1, "flows": -1}}, {"$limit": int(limit)},
    ]


def scan_candidates(scenario=None, min_hosts=20, limit=20, **_):
    """Sources that contact many distinct hosts: horizontal port-scan / botnet fan-out.

    Three $group stages (src,dst,port) -> (src,dst) -> src instead of $addToSet, so a
    scanner hitting thousands of hosts cannot hit the 16 MB document limit.
    """
    return _match(scenario) + [
        {"$group": {"_id": {"s": "$src.ip", "d": "$dst.ip", "p": "$dst.port"}, "flows": {"$sum": 1}}},
        {"$group": {"_id": {"s": "$_id.s", "d": "$_id.d"}, "ports": {"$sum": 1}, "flows": {"$sum": "$flows"}}},
        {"$group": {"_id": "$_id.s", "dst_hosts": {"$sum": 1}, "flows": {"$sum": "$flows"},
                    "max_ports_one_host": {"$max": "$ports"}}},
        {"$match": {"dst_hosts": {"$gte": int(min_hosts)}}},
        {"$sort": {"dst_hosts": -1}}, {"$limit": int(limit)},
    ]


QUERIES = {f.__name__: f for f in [
    class_balance, top_talkers, attacks_per_protocol, flows_over_time, top_dst_ports_malicious,
    conn_state_by_label, traffic_stats_by_label, attack_type_profile, malicious_ratio_per_host,
    scan_candidates,
]}


def run_query(db, name: str, **params) -> list[dict]:
    pipeline = QUERIES[name](**params)
    return list(db[FLOWS].aggregate(pipeline, allowDiskUse=True))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    r = sub.add_parser("run")
    r.add_argument("name", choices=sorted(QUERIES))
    r.add_argument("--scenario")
    r.add_argument("--limit", type=int, default=10)
    r.add_argument("--unit", default="hour", choices=["minute", "hour", "day"])
    r.add_argument("--min-hosts", type=int, default=20)
    r.add_argument("--min-flows", type=int, default=100)
    r.add_argument("--show-pipeline", action="store_true")
    a = ap.parse_args(argv)

    if a.cmd == "list":
        for n, f in sorted(QUERIES.items()):
            print(f"{n:28s} {f.__doc__.splitlines()[0]}")
        return 0
    db = MongoClient(config.MONGO_URI)[config.MONGO_DB]
    params = dict(scenario=a.scenario, limit=a.limit, unit=a.unit, min_hosts=a.min_hosts, min_flows=a.min_flows)
    if a.show_pipeline:
        print(json.dumps(QUERIES[a.name](**params), indent=2))
    t0 = time.perf_counter()
    rows = run_query(db, a.name, **params)
    dt = time.perf_counter() - t0
    for row in rows[: max(a.limit, 50)]:
        print(json.dumps(row, default=str))
    print(f"-- {len(rows)} rows in {dt:.2f}s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
