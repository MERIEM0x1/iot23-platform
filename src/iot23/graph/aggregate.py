"""Collapse flows into graph edges (pure Python / pandas / MongoDB aggregation, no Neo4j here).

One edge = one distinct (scenario, src, dst, proto, dst_port, label, attack_type) with its
flow count, bytes and first/last timestamp. Including label and attack_type in the key keeps
every relationship "pure" (either benign or one attack type), which makes Cypher filters simple.

Sentinels used while aggregating: port -1 = unknown, attack "" = none.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Iterator

import pandas as pd

from iot23.flows_io import iter_flow_chunks

KEY = ["src", "dst", "proto", "port", "label", "attack"]
READ_COLS = ["orig_h", "resp_h", "proto", "resp_p", "label", "detailed_label",
             "orig_bytes", "resp_bytes", "ts"]


@lru_cache(maxsize=2_000_000)
def is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _utc(ts) -> datetime:
    if isinstance(ts, datetime):
        return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    return datetime.fromtimestamp(float(ts), tz=timezone.utc)


def make_row(scenario, src, dst, proto, port, label, attack, flows, bytes_out, bytes_in, first, last) -> dict:
    """Neo4j-ready parameter map for one edge."""
    port = None if port is None or int(port) < 0 else int(port)
    attack = attack or None
    return {
        "scenario": scenario, "src": src, "dst": dst,
        "src_private": is_private(src), "dst_private": is_private(dst),
        "proto": proto, "port": port, "label": label, "attack_type": attack,
        "k": f"{proto}|{'' if port is None else port}|{label}|{attack or ''}",
        "flows": int(flows), "bytes_out": int(bytes_out or 0), "bytes_in": int(bytes_in or 0),
        "first_seen": _utc(first), "last_seen": _utc(last),
    }


# ------------------------------------------------------------------ files source (pandas)
def aggregate_chunk(df: pd.DataFrame) -> pd.DataFrame:
    d = pd.DataFrame({
        "src": df["orig_h"].astype(object), "dst": df["resp_h"].astype(object),
        "proto": df["proto"].astype(object),
        "port": df["resp_p"].fillna(-1).astype("int64"),
        "label": df["label"].astype(object),
        "attack": df["detailed_label"].astype(object).fillna(""),
        "ob": df["orig_bytes"].fillna(0).astype("int64"),
        "rb": df["resp_bytes"].fillna(0).astype("int64"),
        "ts": df["ts"].astype("float64"),
    })
    return (d.groupby(KEY, sort=False)
             .agg(flows=("ts", "size"), bytes_out=("ob", "sum"), bytes_in=("rb", "sum"),
                  first_ts=("ts", "min"), last_ts=("ts", "max"))
             .reset_index())


def merge_partials(parts: list[pd.DataFrame]) -> pd.DataFrame:
    if len(parts) == 1:
        return parts[0]
    return (pd.concat(parts, ignore_index=True)
              .groupby(KEY, sort=False)
              .agg(flows=("flows", "sum"), bytes_out=("bytes_out", "sum"), bytes_in=("bytes_in", "sum"),
                   first_ts=("first_ts", "min"), last_ts=("last_ts", "max"))
              .reset_index())


def aggregate_file(path: Path, chunk_rows: int = 500_000, flush_rows: int = 2_000_000) -> pd.DataFrame:
    """Aggregate a whole scenario file; partial results are merged to bound memory."""
    parts, buffered = [], 0
    for chunk in iter_flow_chunks(path, chunk_rows, columns=READ_COLS):
        p = aggregate_chunk(chunk)
        parts.append(p)
        buffered += len(p)
        if buffered >= flush_rows:
            parts = [merge_partials(parts)]
            buffered = len(parts[0])
    if not parts:
        return pd.DataFrame(columns=KEY + ["flows", "bytes_out", "bytes_in", "first_ts", "last_ts"])
    return merge_partials(parts).sort_values(["first_ts", "src", "dst"], kind="stable").reset_index(drop=True)


def rows_from_frame(scenario: str, edges: pd.DataFrame) -> Iterator[dict]:
    for r in edges.itertuples(index=False):
        yield make_row(scenario, r.src, r.dst, r.proto, r.port, r.label, r.attack,
                       r.flows, r.bytes_out, r.bytes_in, r.first_ts, r.last_ts)


def rows_from_files(scenario: str, path: Path, chunk_rows: int = 500_000) -> Iterator[dict]:
    yield from rows_from_frame(scenario, aggregate_file(path, chunk_rows))


# ------------------------------------------------------------------ MongoDB source
def mongo_edge_pipeline(scenario: str) -> list[dict]:
    return [
        {"$match": {"scenario": scenario}},
        {"$group": {
            "_id": {"src": "$src.ip", "dst": "$dst.ip", "proto": "$proto",
                    "port": {"$ifNull": ["$dst.port", -1]}, "label": "$label",
                    "attack": {"$ifNull": ["$attack_type", ""]}},
            "flows": {"$sum": 1}, "bytes_out": {"$sum": "$orig.bytes"}, "bytes_in": {"$sum": "$resp.bytes"},
            "first": {"$min": "$ts"}, "last": {"$max": "$ts"}}},
        {"$sort": {"first": 1}},
    ]


def rows_from_mongo(scenario: str, db) -> Iterator[dict]:
    cur = db["flows"].aggregate(mongo_edge_pipeline(scenario), allowDiskUse=True, batchSize=5000)
    for d in cur:
        k = d["_id"]
        yield make_row(scenario, k["src"], k["dst"], k["proto"], k["port"], k["label"], k["attack"],
                       d["flows"], d["bytes_out"], d["bytes_in"], d["first"], d["last"])
