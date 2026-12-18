"""Parse raw Zeek ``conn.log.labeled`` files (IoT-23) into clean flow files.

Pipeline for each scenario found under ``data/raw``:

1. Provenance pass: SHA-256 of the raw file + line counts (header, blank, data).
2. Read the ``#fields`` header, handle the IoT-23 quirk where the last column is
   ``tunnel_parents   label   detailed-label`` (three values separated by spaces,
   not tabs).
3. Stream the file in chunks and clean each chunk:
   - ``-`` and ``(empty)`` become null
   - strict typing (ints, floats, booleans), failed casts become null and are counted
   - labels normalised to ``Benign`` / ``Malicious``, attack names canonicalised
   - rows dropped (and counted by reason) when a key field is missing, the label is
     invalid, a port is out of range, or the ``uid`` is duplicated
   - negative durations / byte / packet counts are nullified (and counted)
4. Write ``flows/<scenario>.csv`` (and/or ``.parquet``) + ``quality/<scenario>.json``.
5. Write a global ``quality_report.md`` / ``quality_report.json``.

Usage::

    python -m iot23.ingest.parse_conn_log                       # all scenarios in data/raw
    python -m iot23.ingest.parse_conn_log --format both --force
    python -m iot23.ingest.parse_conn_log --scenario Capture-1-1 --limit-rows 100000
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from iot23.config import PROCESSED_DIR, RAW_DIR

PARSER_VERSION = "1.0.0"
NULL_TOKENS = ["-", "(empty)"]
READ_NA_VALUES = NULL_TOKENS + [""]  # "" appears when a line has fewer columns than the header

RENAME = {
    "id.orig_h": "orig_h",
    "id.orig_p": "orig_p",
    "id.resp_h": "resp_h",
    "id.resp_p": "resp_p",
    "detailed-label": "detailed_label",
}

FLOAT_COLS = ["ts", "duration"]
PORT_COLS = ["orig_p", "resp_p"]
COUNT_COLS = ["orig_bytes", "resp_bytes", "missed_bytes", "orig_pkts",
              "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]
INT_COLS = PORT_COLS + COUNT_COLS
BOOL_COLS = ["local_orig", "local_resp"]
STR_COLS = ["uid", "orig_h", "resp_h", "proto", "service", "conn_state", "history",
            "tunnel_parents", "label", "detailed_label"]
REQUIRED = ["ts", "uid", "orig_h", "resp_h", "proto"]

OUT_COLS = ["scenario", "row_no", "ts", "uid", "orig_h", "orig_p", "resp_h", "resp_p",
            "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
            "local_orig", "local_resp", "missed_bytes", "history", "orig_pkts",
            "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents", "label",
            "detailed_label", "is_malicious"]

LABELS = {"benign": "Benign", "malicious": "Malicious"}
KNOWN_ATTACKS = [
    "PartOfAHorizontalPortScan", "Okiru", "DDoS", "C&C", "Attack", "FileDownload",
    "HeartBeat", "C&C-HeartBeat", "C&C-Torii", "C&C-FileDownload",
    "C&C-HeartBeat-FileDownload", "C&C-Mirai", "C&C-PartOfAHorizontalPortScan",
    "C&C-HeartBeat-Attack", "Okiru-Attack",
]
CANON_ATTACKS = {a.lower(): a for a in KNOWN_ATTACKS}

SCENARIO_RE = re.compile(r"CTU-[A-Za-z]+(?:-[A-Za-z]+)*-Capture-\d+-\d+")


# --------------------------------------------------------------------------- stats
@dataclass
class ScenarioStats:
    scenario: str
    source_file: str
    sha256: str = ""
    lines_total: int = 0
    lines_comment: int = 0
    lines_blank: int = 0
    rows_read: int = 0
    rows_kept: int = 0
    drops: Counter = field(default_factory=Counter)
    fixes: Counter = field(default_factory=Counter)
    nulls: Counter = field(default_factory=Counter)
    labels: Counter = field(default_factory=Counter)
    attack_types: Counter = field(default_factory=Counter)
    protos: Counter = field(default_factory=Counter)
    conn_states: Counter = field(default_factory=Counter)
    ts_min: float | None = None
    ts_max: float | None = None
    uid_hashes: list = field(default_factory=list)
    limited: bool = False
    seconds: float = 0.0
    outputs: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        all_h = np.concatenate(self.uid_hashes) if self.uid_hashes else np.array([], dtype=np.uint64)
        cross_dups = int(len(all_h) - len(np.unique(all_h)))
        lines_data = self.lines_total - self.lines_comment - self.lines_blank
        malformed = None if self.limited else int(lines_data - self.rows_read)
        n = max(self.rows_kept, 1)

        def iso(t):
            return None if t is None else datetime.fromtimestamp(t, tz=timezone.utc).isoformat()

        return {
            "scenario": self.scenario,
            "source_file": self.source_file,
            "sha256": self.sha256,
            "parser_version": PARSER_VERSION,
            "parsed_at": datetime.now(timezone.utc).isoformat(),
            "seconds": round(self.seconds, 2),
            "rows_per_sec": round(self.rows_read / self.seconds) if self.seconds else None,
            "lines": {"total": self.lines_total, "comment": self.lines_comment,
                      "blank": self.lines_blank, "data": lines_data,
                      "malformed_skipped": malformed},
            "rows_read": self.rows_read,
            "rows_kept": self.rows_kept,
            "rows_dropped": self.rows_read - self.rows_kept,
            "drops": dict(self.drops),
            "fixes": {k: v for k, v in self.fixes.items() if v},
            "duplicate_uid_across_chunks": cross_dups,
            "nulls": {k: int(v) for k, v in self.nulls.items()},
            "null_pct": {k: round(100 * v / n, 3) for k, v in self.nulls.items()},
            "labels": dict(self.labels),
            "attack_types": dict(self.attack_types),
            "protos": dict(self.protos),
            "conn_states": dict(self.conn_states),
            "ts_min": iso(self.ts_min),
            "ts_max": iso(self.ts_max),
            "outputs": self.outputs,
            "limited_run": self.limited,
        }


# --------------------------------------------------------------------------- reading
def infer_scenario(path: Path, root: Path) -> str:
    m = SCENARIO_RE.search(str(path))
    if m:
        return m.group(0)
    parent = path.parent
    if parent.name.lower() in {"bro", "zeek"}:
        parent = parent.parent
    return parent.name or path.stem


def scan_file(path: Path) -> tuple[str, int, int, int]:
    """Single pass: sha256 + number of lines / comment lines / blank lines."""
    h = hashlib.sha256()
    total = comment = blank = 0
    with open(path, "rb") as fh:
        for line in fh:
            h.update(line)
            total += 1
            if line.startswith(b"#"):
                comment += 1
            elif not line.strip():
                blank += 1
    return h.hexdigest(), total, comment, blank


def read_header(path: Path) -> tuple[list[str], str | None]:
    """Return the ``#fields`` names and the first data line."""
    fields, first = None, None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#fields"):
                fields = line.rstrip("\r\n").split("\t")[1:]
            elif not line.startswith("#") and line.strip():
                first = line.rstrip("\r\n")
                break
    if fields is None:
        raise ValueError(f"{path}: no '#fields' header found (is this a Zeek log?)")
    return fields, first


def plan_columns(fields: list[str], first_line: str | None) -> tuple[list[str], str | None]:
    """Decide the column names used to read the file.

    Returns (names, tail_col). ``tail_col`` is the name of the combined
    ``tunnel_parents   label   detailed-label`` column to split, or None.
    """
    last = fields[-1]
    combined = len(last.split()) >= 2 and "label" in last
    if not combined:
        return fields, None
    n_cols_data = first_line.count("\t") + 1 if first_line else len(fields)
    if n_cols_data == len(fields) + 2:  # header says 1 column, data has 3 tab-separated
        return fields[:-1] + last.split(), None
    return fields[:-1] + ["_tail"], "_tail"


# --------------------------------------------------------------------------- cleaning
def _to_int(s: pd.Series) -> pd.Series:
    x = pd.to_numeric(s, errors="coerce").astype("float64")
    x = x.where(np.isfinite(x) & (x == np.floor(x)))  # drop 1.5, inf, ...
    return x.astype("Int64")


def _nullify_tokens(s: pd.Series) -> pd.Series:
    s = s.astype(object)
    return s.where(~s.isin(NULL_TOKENS), np.nan)


def clean_chunk(df: pd.DataFrame, tail_col: str | None, scenario: str,
                row_base: int, st: ScenarioStats) -> pd.DataFrame:
    df = df.copy()
    df.insert(0, "row_no", row_base + np.arange(len(df), dtype=np.int64))

    # 1. split the combined tail column
    if tail_col:
        parts = df[tail_col].astype(object).str.strip().str.split(r"\s+", n=2, expand=True, regex=True)
        parts = parts.reindex(columns=[0, 1, 2])
        df["tunnel_parents"], df["label"], df["detailed-label"] = parts[0], parts[1], parts[2]
        df = df.drop(columns=tail_col)
    df = df.rename(columns=RENAME)
    for c in STR_COLS + FLOAT_COLS + INT_COLS + BOOL_COLS:
        if c not in df.columns:
            df[c] = np.nan
    for c in ["tunnel_parents", "label", "detailed_label"]:  # tail values carry null tokens too
        df[c] = _nullify_tokens(df[c])
    for c in STR_COLS:
        df[c] = df[c].astype(object)

    # 2. typing (count failed casts)
    for c in FLOAT_COLS:
        before = df[c].notna()
        df[c] = pd.to_numeric(df[c], errors="coerce").astype("float64")
        st.fixes[f"type_error_{c}"] += int((before & df[c].isna()).sum())
    for c in INT_COLS:
        before = df[c].notna()
        df[c] = _to_int(df[c])
        st.fixes[f"type_error_{c}"] += int((before & df[c].isna()).sum())
    for c in BOOL_COLS:
        raw = df[c].astype(object)
        mapped = raw.map({"T": True, "F": False})
        st.fixes[f"type_error_{c}"] += int((raw.notna() & mapped.isna()).sum())
        df[c] = mapped.astype("boolean")

    # 3. label normalisation
    raw_label = df["label"].astype(object).str.strip().str.lower()
    df["label"] = raw_label.map(LABELS).astype(object)
    det = df["detailed_label"].astype(object).str.strip()
    canon = det.str.lower().map(CANON_ATTACKS)
    df["detailed_label"] = canon.where(canon.notna(), det).astype(object)

    # 4. negative values are impossible -> null (not dropped)
    for c in ["duration"] + COUNT_COLS:
        neg = (df[c] < 0).to_numpy(dtype=bool, na_value=False) if str(df[c].dtype) == "Int64" \
            else (df[c] < 0).to_numpy(dtype=bool)
        if neg.any():
            st.fixes[f"negative_{c}_nullified"] += int(neg.sum())
            df[c] = df[c].mask(neg)

    # 5. row drops, each row counted once under the first matching reason
    keep = np.ones(len(df), dtype=bool)

    def drop(reason: str, mask) -> None:
        nonlocal keep
        m = np.asarray(mask, dtype=bool) & keep
        if m.any():
            st.drops[reason] += int(m.sum())
            keep = keep & ~m

    drop("missing_required_field", df[REQUIRED].isna().any(axis=1).to_numpy())
    drop("invalid_label", df["label"].isna().to_numpy())
    bad_port = np.zeros(len(df), dtype=bool)
    for c in PORT_COLS:
        bad_port |= ((df[c] < 0) | (df[c] > 65535)).to_numpy(dtype=bool, na_value=False)
    drop("port_out_of_range", bad_port)
    dup = np.zeros(len(df), dtype=bool)
    if keep.any():
        dup[keep] = df.loc[keep, "uid"].duplicated().to_numpy()
    drop("duplicate_uid_in_chunk", dup)

    df = df.loc[keep].copy()
    df["scenario"] = scenario
    df["is_malicious"] = (df["label"] == "Malicious").astype("int8")
    df = df[OUT_COLS]

    # 6. statistics on kept rows
    st.rows_kept += len(df)
    if len(df):
        st.nulls.update({c: int(v) for c, v in df.isna().sum().items() if v})
        st.labels.update(df["label"].value_counts().to_dict())
        st.attack_types.update(df["detailed_label"].dropna().value_counts().to_dict())
        st.protos.update(df["proto"].value_counts().to_dict())
        st.conn_states.update(df["conn_state"].dropna().value_counts().to_dict())
        lo, hi = float(df["ts"].min()), float(df["ts"].max())
        st.ts_min = lo if st.ts_min is None else min(st.ts_min, lo)
        st.ts_max = hi if st.ts_max is None else max(st.ts_max, hi)
        st.uid_hashes.append(pd.util.hash_array(df["uid"].to_numpy(dtype=object)))
        st.fixes["flag_benign_with_attack_type"] += int(((df["label"] == "Benign") & df["detailed_label"].notna()).sum())
        st.fixes["flag_malicious_without_attack_type"] += int(((df["label"] == "Malicious") & df["detailed_label"].isna()).sum())
    return df


# --------------------------------------------------------------------------- writing
def _parquet_schema():
    import pyarrow as pa
    types = {c: pa.string() for c in STR_COLS + ["scenario"]}
    types.update({c: pa.int64() for c in INT_COLS + ["row_no"]})
    types.update({c: pa.float64() for c in FLOAT_COLS})
    types.update({c: pa.bool_() for c in BOOL_COLS})
    types["is_malicious"] = pa.int8()
    return pa.schema([(c, types[c]) for c in OUT_COLS])


class FlowWriter:
    """Writes to temporary files, renames them only when the scenario succeeded."""

    def __init__(self, flows_dir: Path, scenario: str, fmt: str):
        flows_dir.mkdir(parents=True, exist_ok=True)
        self.fmts = ["csv", "parquet"] if fmt == "both" else [fmt]
        self.final = {f: flows_dir / f"{scenario}.{f}" for f in self.fmts}
        self.tmp = {f: p.with_suffix(p.suffix + ".tmp") for f, p in self.final.items()}
        self._csv = None
        self._csv_header = True
        self._pq = None
        self._any = False

    def write(self, df: pd.DataFrame) -> None:
        self._any = True
        if "csv" in self.fmts:
            if self._csv is None:
                self._csv = open(self.tmp["csv"], "w", newline="", encoding="utf-8")
            df.to_csv(self._csv, index=False, header=self._csv_header, na_rep="")
            self._csv_header = False
        if "parquet" in self.fmts:
            import pyarrow as pa
            import pyarrow.parquet as pq
            schema = _parquet_schema()
            if self._pq is None:
                self._pq = pq.ParquetWriter(self.tmp["parquet"], schema)
            self._pq.write_table(pa.Table.from_pandas(df, schema=schema, preserve_index=False))

    def close(self, commit: bool) -> dict:
        if commit and not self._any:  # every row dropped: still emit an empty, well-formed file
            self.write(pd.DataFrame({c: [] for c in OUT_COLS}))
        if self._csv:
            self._csv.close()
        if self._pq:
            self._pq.close()
        out = {}
        for f in self.fmts:
            if commit and self.tmp[f].exists():
                os.replace(self.tmp[f], self.final[f])
                out[f] = f"flows/{self.final[f].name}"
            elif self.tmp[f].exists():
                self.tmp[f].unlink()
        return out


# --------------------------------------------------------------------------- driver
def process_file(path: Path, input_root: Path, out_dir: Path, fmt: str = "csv",
                 chunk_rows: int = 500_000, max_rows: int | None = None) -> dict:
    scenario = infer_scenario(path, input_root)
    t0 = time.perf_counter()
    try:
        source = str(path.relative_to(input_root))
    except ValueError:
        source = str(path)
    st = ScenarioStats(scenario=scenario, source_file=source, limited=bool(max_rows))
    st.sha256, st.lines_total, st.lines_comment, st.lines_blank = scan_file(path)
    fields, first = read_header(path)
    names, tail_col = plan_columns(fields, first)

    writer = FlowWriter(out_dir / "flows", scenario, fmt)
    ok = False
    try:
        reader = pd.read_csv(path, sep="\t", comment="#", header=None, names=names, dtype=str,
                             na_values=READ_NA_VALUES, keep_default_na=False, quoting=3,
                             on_bad_lines="skip", chunksize=chunk_rows)
        row_base = 0
        for chunk in reader:
            st.rows_read += len(chunk)
            writer.write(clean_chunk(chunk, tail_col, scenario, row_base, st))
            row_base += len(chunk)
            if max_rows and st.rows_read >= max_rows:
                break
        ok = True
    finally:
        st.outputs = writer.close(commit=ok)
    st.seconds = time.perf_counter() - t0

    report = st.to_dict()
    qdir = out_dir / "quality"
    qdir.mkdir(parents=True, exist_ok=True)
    (qdir / f"{scenario}.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return report


def write_summary(out_dir: Path, reports: list[dict]) -> None:
    reports = sorted(reports, key=lambda r: r["scenario"])
    tot = Counter()
    lines = ["# IoT-23 ingestion quality report", "",
             f"Generated: {datetime.now(timezone.utc).isoformat()} - parser v{PARSER_VERSION}", "",
             "| Scenario | Rows read | Kept | Dropped | Benign | Malicious | % malicious | Dup uid | Top attack types |",
             "|---|---:|---:|---:|---:|---:|---:|---:|---|"]
    single_class = []
    for r in reports:
        b, m = r["labels"].get("Benign", 0), r["labels"].get("Malicious", 0)
        tot.update({"read": r["rows_read"], "kept": r["rows_kept"], "b": b, "m": m})
        pct = f"{100 * m / (b + m):.1f}" if b + m else "n/a"
        if b + m and (b == 0 or m == 0):
            single_class.append(r["scenario"])
        top = ", ".join(f"{k} ({v:,})" for k, v in
                        sorted(r["attack_types"].items(), key=lambda kv: -kv[1])[:3])
        lines.append(f"| {r['scenario']} | {r['rows_read']:,} | {r['rows_kept']:,} | "
                     f"{r['rows_dropped']:,} | {b:,} | {m:,} | {pct} | "
                     f"{r['duplicate_uid_across_chunks']:,} | {top} |")
    pct = f"{100 * tot['m'] / (tot['b'] + tot['m']):.1f}" if tot["b"] + tot["m"] else "n/a"
    lines += ["", f"**Total**: {tot['read']:,} rows read, {tot['kept']:,} kept, "
                  f"{tot['b']:,} benign / {tot['m']:,} malicious ({pct}% malicious).", ""]
    if single_class:
        lines += ["**Single-class scenarios** (matter for train/test splits): "
                  + ", ".join(single_class), ""]
    lines += ["Per-scenario details (drops by reason, nulls, protocols, provenance hash): "
              "`quality/<scenario>.json`."]
    (out_dir / "quality_report.md").write_text("\n".join(lines), encoding="utf-8")
    (out_dir / "quality_report.json").write_text(json.dumps(reports, indent=2, default=str), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", type=Path, default=RAW_DIR, help="folder with conn.log.labeled files (searched recursively)")
    ap.add_argument("--output", type=Path, default=PROCESSED_DIR)
    ap.add_argument("--format", choices=["csv", "parquet", "both"], default="csv")
    ap.add_argument("--chunk-rows", type=int, default=500_000)
    ap.add_argument("--scenario", help="only process scenarios whose name contains this text")
    ap.add_argument("--limit-rows", type=int, help="stop after N rows per file (quick tests)")
    ap.add_argument("--force", action="store_true", help="re-process scenarios that already have a quality file")
    args = ap.parse_args(argv)

    files = sorted(args.input.rglob("*conn.log.labeled"))
    if args.scenario:
        files = [f for f in files if args.scenario in infer_scenario(f, args.input)]
    if not files:
        print(f"No conn.log.labeled files found under {args.input}. See scripts/download_iot23.md.")
        return 1

    reports = []
    for i, f in enumerate(files, 1):
        scenario = infer_scenario(f, args.input)
        qfile = args.output / "quality" / f"{scenario}.json"
        if qfile.exists() and not args.force:
            print(f"[{i}/{len(files)}] {scenario}: already processed (use --force to redo)")
            reports.append(json.loads(qfile.read_text(encoding="utf-8")))
            continue
        print(f"[{i}/{len(files)}] {scenario}: parsing {f.name} ...", flush=True)
        r = process_file(f, args.input, args.output, args.format, args.chunk_rows, args.limit_rows)
        print(f"    {r['rows_read']:,} read, {r['rows_kept']:,} kept, drops={r['drops']}, "
              f"{r['seconds']}s ({r['rows_per_sec']} rows/s)")
        reports.append(r)
    write_summary(args.output, reports)
    print(f"Report: {args.output / 'quality_report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
