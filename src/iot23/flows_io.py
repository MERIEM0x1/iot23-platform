"""Shared helpers to read the cleaned flows (processed files or MongoDB).

Used by the MongoDB loader, the Neo4j graph builder and the Redis replay.
"""
from __future__ import annotations

import calendar
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

import pandas as pd

CSV_DTYPES = {
    **{c: "string" for c in ["scenario", "uid", "orig_h", "resp_h", "proto", "service",
                             "conn_state", "history", "tunnel_parents", "label", "detailed_label"]},
    **{c: "Int64" for c in ["row_no", "orig_p", "resp_p", "orig_bytes", "resp_bytes",
                            "missed_bytes", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]},
    "ts": "float64", "duration": "float64",
    "local_orig": "boolean", "local_resp": "boolean", "is_malicious": "int8",
}


def iter_flow_chunks(path: Path, chunk_rows: int, columns: list[str] | None = None) -> Iterator[pd.DataFrame]:
    """Yield DataFrames from a processed flow file (.csv or .parquet) with stable dtypes."""
    if path.suffix == ".parquet":
        import pyarrow as pa
        import pyarrow.parquet as pq
        mapper = {pa.int64(): pd.Int64Dtype(), pa.bool_(): pd.BooleanDtype()}.get
        for batch in pq.ParquetFile(path).iter_batches(batch_size=chunk_rows, columns=columns):
            yield batch.to_pandas(types_mapper=mapper)
    else:
        dtypes = {c: t for c, t in CSV_DTYPES.items() if columns is None or c in columns}
        yield from pd.read_csv(path, chunksize=chunk_rows, dtype=dtypes, usecols=columns,
                               keep_default_na=False, na_values=[""])


def list_flow_files(processed_dir: Path, scenario: str | None = None) -> list[Path]:
    """Flow files in data/processed/flows, parquet preferred when both formats exist."""
    d = processed_dir / "flows"
    files = sorted(list(d.glob("*.csv")) + list(d.glob("*.parquet")), key=lambda p: (p.stem, p.suffix != ".parquet"))
    seen, out = set(), []
    for f in files:
        if f.stem not in seen:
            seen.add(f.stem)
            out.append(f)
    return [f for f in out if not scenario or scenario in f.stem]


def _none(v):
    return None if v is None or (isinstance(v, float) and v != v) or v is pd.NA else v


def _epoch(dt: datetime) -> float:
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return calendar.timegm(dt.utctimetuple()) + dt.microsecond / 1e6


def iter_events_from_files(processed_dir: Path, scenario: str, limit: int | None = None,
                           chunk_rows: int = 200_000) -> Iterator[dict]:
    """Flows of ONE scenario as plain dicts, sorted by ts inside each chunk."""
    files = list_flow_files(processed_dir, scenario)
    if not files:
        raise FileNotFoundError(f"no processed flow file matches scenario '{scenario}'")
    n = 0
    for chunk in iter_flow_chunks(files[0], chunk_rows):
        chunk = chunk.sort_values("ts", kind="stable")
        obj = chunk.astype(object).where(chunk.notna(), None)
        for r in obj.itertuples(index=False):
            yield {"scenario": r.scenario, "uid": r.uid, "ts": float(r.ts), "src": r.orig_h, "dst": r.resp_h,
                   "port": None if r.resp_p is None else int(r.resp_p), "proto": r.proto,
                   "conn_state": r.conn_state, "label": r.label, "attack": r.detailed_label,
                   "ob": 0 if r.orig_bytes is None else int(r.orig_bytes),
                   "rb": 0 if r.resp_bytes is None else int(r.resp_bytes),
                   "dur": 0.0 if r.duration is None else float(r.duration)}
            n += 1
            if limit and n >= limit:
                return


def iter_events_from_mongo(db, scenario: str, limit: int | None = None) -> Iterator[dict]:
    """Same event dicts, read from MongoDB in time order (uses index ix_scenario_ts)."""
    proj = {"uid": 1, "ts": 1, "src.ip": 1, "dst.ip": 1, "dst.port": 1, "proto": 1, "conn_state": 1,
            "label": 1, "attack_type": 1, "orig.bytes": 1, "resp.bytes": 1, "duration": 1, "scenario": 1}
    cur = db["flows"].find({"scenario": scenario}, proj).sort("ts", 1).batch_size(5000)
    if limit:
        cur = cur.limit(limit)
    for d in cur:
        yield {"scenario": d["scenario"], "uid": d["uid"], "ts": _epoch(d["ts"]),
               "src": d["src"]["ip"], "dst": d["dst"]["ip"], "port": d["dst"].get("port"),
               "proto": d.get("proto"), "conn_state": d.get("conn_state"), "label": d.get("label"),
               "attack": d.get("attack_type"), "ob": d.get("orig", {}).get("bytes", 0),
               "rb": d.get("resp", {}).get("bytes", 0), "dur": d.get("duration", 0.0)}


def iter_events(source: str, scenario: str, limit: int | None = None, processed_dir: Path | None = None,
                db=None) -> Iterator[dict]:
    if source == "mongo":
        return iter_events_from_mongo(db, scenario, limit)
    return iter_events_from_files(processed_dir, scenario, limit)
