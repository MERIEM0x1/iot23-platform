"""Load cleaned flow files (data/processed/flows) into MongoDB.

Usage::

    python -m iot23.mongo.load                      # load everything, then build indexes
    python -m iot23.mongo.load --drop               # start from an empty flows collection
    python -m iot23.mongo.load --scenario Capture-1-1
    python -m iot23.mongo.load --indexes-first      # benchmark: ingestion cost WITH indexes
    python -m iot23.mongo.load --no-indexes --no-validator   # raw speed baseline

Idempotent: ``_id = scenario:uid``, so re-running skips documents already stored
(they are counted as duplicates, not errors). After each scenario the loader checks
that the number of stored documents matches the parser's quality report.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
from pymongo import MongoClient
from pymongo.errors import BulkWriteError

from iot23 import config
from iot23.flows_io import CSV_DTYPES, iter_flow_chunks, list_flow_files  # noqa: F401 (re-exported)
from iot23.mongo import schema

def _compact(d: dict) -> dict:
    return {k: v for k, v in d.items() if v is not None}


def _int(v):
    return None if v is None else int(v)


def _float(v):
    return None if v is None else float(v)


def _bool(v):
    return None if v is None else bool(v)


def to_docs(df: pd.DataFrame, prov: dict) -> list[dict]:
    """Turn a chunk of the processed table into nested MongoDB documents."""
    ts = pd.DatetimeIndex(pd.to_datetime(df["ts"], unit="s", utc=True)).to_pydatetime()
    obj = df.astype(object).where(df.notna(), None)
    docs = []
    for i, r in enumerate(obj.itertuples(index=False)):
        docs.append(_compact({
            "_id": f"{r.scenario}:{r.uid}",
            "scenario": r.scenario,
            "uid": r.uid,
            "ts": ts[i],
            "src": _compact({"ip": r.orig_h, "port": _int(r.orig_p)}),
            "dst": _compact({"ip": r.resp_h, "port": _int(r.resp_p)}),
            "proto": r.proto,
            "service": r.service,
            "conn_state": r.conn_state,
            "history": r.history,
            "duration": _float(r.duration),
            "orig": _compact({"bytes": _int(r.orig_bytes), "pkts": _int(r.orig_pkts),
                              "ip_bytes": _int(r.orig_ip_bytes)}) or None,
            "resp": _compact({"bytes": _int(r.resp_bytes), "pkts": _int(r.resp_pkts),
                              "ip_bytes": _int(r.resp_ip_bytes)}) or None,
            "missed_bytes": _int(r.missed_bytes),
            "local_orig": _bool(r.local_orig),
            "local_resp": _bool(r.local_resp),
            "tunnel_parents": r.tunnel_parents,
            "label": r.label,
            "is_malicious": bool(r.is_malicious),
            "attack_type": r.detailed_label,
            "prov": {**prov, "row_no": int(r.row_no)},
        }))
    return docs


def insert_batch(coll, docs: list[dict]) -> dict:
    """insert_many(ordered=False); duplicates (11000) are counted, other errors are reported."""
    out = {"inserted": 0, "duplicates": 0, "errors": 0, "messages": []}
    try:
        out["inserted"] = len(coll.insert_many(docs, ordered=False).inserted_ids)
    except BulkWriteError as e:
        errs = e.details.get("writeErrors", [])
        out["inserted"] = e.details.get("nInserted", 0)
        for w in errs:
            if w.get("code") == 11000:
                out["duplicates"] += 1
            else:
                out["errors"] += 1
                if len(out["messages"]) < 3:
                    out["messages"].append(f"code {w.get('code')}: {str(w.get('errmsg'))[:200]}")
    return out


def load_scenario(db, flow_file: Path, quality: dict, run_id: str, batch_size: int,
                  chunk_rows: int) -> dict:
    scenario = flow_file.stem
    prov = {
        "source_file": quality.get("source_file", flow_file.name),
        "sha256": quality.get("sha256", ""),
        "parser_version": quality.get("parser_version", ""),
        "ingested_at": datetime.now(timezone.utc),
        "run_id": run_id,
    }
    prov = {k: v for k, v in prov.items() if v}
    tot = {"inserted": 0, "duplicates": 0, "errors": 0, "messages": []}
    t0 = time.perf_counter()
    for chunk in iter_flow_chunks(flow_file, chunk_rows):
        docs = to_docs(chunk, prov)
        for i in range(0, len(docs), batch_size):
            r = insert_batch(db[schema.FLOWS], docs[i:i + batch_size])
            for k in ("inserted", "duplicates", "errors"):
                tot[k] += r[k]
            tot["messages"] = (tot["messages"] + r["messages"])[:5]
    secs = time.perf_counter() - t0
    stored = db[schema.FLOWS].count_documents({"scenario": scenario})
    expected = quality.get("rows_kept")
    if expected is not None:
        expected -= quality.get("duplicate_uid_across_chunks", 0)
    res = {
        "scenario": scenario, **tot, "seconds": round(secs, 2),
        "docs_per_sec": round(tot["inserted"] / secs) if secs and tot["inserted"] else 0,
        "stored": stored, "expected": expected,
        "verified": expected is None or stored == expected,
    }
    db[schema.SCENARIOS].replace_one({"_id": scenario}, {
        "_id": scenario, "source_file": prov.get("source_file"), "sha256": prov.get("sha256"),
        "parser_version": prov.get("parser_version"),
        "rows_read": quality.get("rows_read"), "rows_kept": quality.get("rows_kept"),
        "drops": quality.get("drops", {}), "label_counts": quality.get("labels", {}),
        "attack_types": quality.get("attack_types", {}), "protos": quality.get("protos", {}),
        "ts_min": quality.get("ts_min"), "ts_max": quality.get("ts_max"),
        "loaded_at": datetime.now(timezone.utc), "run_id": run_id, "stored_docs": stored,
    }, upsert=True)
    return res


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", type=Path, default=config.PROCESSED_DIR)
    ap.add_argument("--scenario", help="only scenarios whose name contains this text")
    ap.add_argument("--drop", action="store_true", help="drop the flows collection first")
    ap.add_argument("--batch-size", type=int, default=10_000)
    ap.add_argument("--chunk-rows", type=int, default=200_000)
    ap.add_argument("--no-indexes", action="store_true", help="do not create secondary indexes")
    ap.add_argument("--indexes-first", action="store_true", help="create indexes before loading")
    ap.add_argument("--no-validator", action="store_true", help="create the collection without $jsonSchema validation")
    args = ap.parse_args(argv)

    files = list_flow_files(args.input, args.scenario)
    if not files:
        print(f"No flow files in {flows_dir}. Run `make ingest` first.")
        return 1

    # Long socket timeout: index builds and counts on millions of documents can exceed pymongo's 20 s default.
    client = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=5000, socketTimeoutMS=900_000)
    client.admin.command("ping")
    db = client[config.MONGO_DB]
    schema.ensure_flows_collection(db, validator=not args.no_validator, drop=args.drop)
    if not args.indexes_first and not args.no_indexes:
        # The per-scenario verification count filters on `scenario`. Without this index every count scans the
        # WHOLE collection (slower and slower as it grows, and it timed out on a 1M+ document collection).
        # The other indexes are still built once at the end, which is faster than maintaining them during the load.
        db[schema.FLOWS].create_index([("scenario", 1), ("ts", 1)], name="ix_scenario_ts")
    idx_times = {}
    if args.indexes_first and not args.no_indexes:
        idx_times = schema.create_indexes(db)

    run_id = uuid.uuid4().hex[:12]
    started = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    results = []
    for i, f in enumerate(files, 1):
        qf = args.input / "quality" / f"{f.stem}.json"
        quality = json.loads(qf.read_text(encoding="utf-8")) if qf.exists() else {}
        print(f"[{i}/{len(files)}] {f.stem} ...", flush=True)
        r = load_scenario(db, f, quality, run_id, args.batch_size, args.chunk_rows)
        flag = "OK" if r["verified"] else f"MISMATCH (expected {r['expected']})"
        print(f"    inserted={r['inserted']:,} dup={r['duplicates']:,} err={r['errors']:,} "
              f"{r['seconds']}s ({r['docs_per_sec']:,} docs/s) stored={r['stored']:,} {flag}")
        for m in r["messages"]:
            print("    !", m)
        results.append(r)
    total_secs = time.perf_counter() - t0
    if not args.no_indexes and not args.indexes_first:
        idx_times = schema.create_indexes(db)
        print("Indexes built:", idx_times)

    total_ins = sum(r["inserted"] for r in results)
    run = {
        "_id": run_id, "started_at": started, "finished_at": datetime.now(timezone.utc),
        "load_seconds": round(total_secs, 2), "docs_inserted": total_ins,
        "docs_per_sec": round(total_ins / total_secs) if total_secs else 0,
        "indexes": "first" if args.indexes_first else ("none" if args.no_indexes else "after"),
        "validator": not args.no_validator, "batch_size": args.batch_size,
        "index_build_seconds": idx_times, "scenarios": results,
    }
    db[schema.RUNS].insert_one(run)
    (args.input / "mongo_load_metrics.json").write_text(json.dumps(run, indent=2, default=str), encoding="utf-8")
    print(f"Done: {total_ins:,} docs in {total_secs:.1f}s ({run['docs_per_sec']:,} docs/s). "
          f"Total in collection: {db[schema.FLOWS].estimated_document_count():,}")
    return 0 if all(r["verified"] and r["errors"] == 0 for r in results) else 2


if __name__ == "__main__":
    sys.exit(main())
