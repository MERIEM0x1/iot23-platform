"""Feature engineering for flow-level intrusion detection, plus feature export.

What is (and is NOT) a feature
------------------------------
Used:     flow statistics (sizes, packets, duration, ratios, rates), protocol / connection state /
          service, TCP history flags, destination port class, internal/external flags, and
          "context" counts of what the same source / destination did in the same 60 s window.
Never:    IP addresses, scenario name, timestamp, row number, uid. Those identify a capture or a
          device, so a model could memorise them (leakage) instead of learning behaviour.
          They are kept next to the features as metadata for splitting and analysis only.

Context features look at the whole window, including flows after the current one: fine for offline
training and analysis, but a real-time detector would have to use trailing windows only (the Redis
counters work that way).

Usage::

    python -m iot23.ml.features                         # all scenarios -> data/processed/ml/features/*.parquet
    python -m iot23.ml.features --format csv --scenario Capture-1-1
    python -m iot23.ml.features --no-context
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from iot23 import config
from iot23.flows_io import iter_flow_chunks, list_flow_files
from iot23.graph.aggregate import is_private

READ_COLS = ["scenario", "ts", "orig_h", "orig_p", "resp_h", "resp_p", "proto", "service", "duration",
             "orig_bytes", "resp_bytes", "conn_state", "missed_bytes", "history", "orig_pkts",
             "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "label", "detailed_label", "is_malicious"]

PROTOS = ["tcp", "udp", "icmp"]
STATES = ["S0", "S1", "SF", "REJ", "S2", "S3", "RSTO", "RSTR", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"]
SERVICES = ["dns", "http", "ssl", "dhcp", "ntp", "irc", "ssh", "ftp", "smtp"]
HIST_CHARS = "ShAaDdFfRr"   # upper case = originator side, lower case = responder side

BASE_COLUMNS = ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "orig_ip_bytes",
                "resp_ip_bytes", "missed_bytes", "bytes_ratio", "pkts_ratio", "orig_bytes_per_pkt",
                "resp_bytes_per_pkt", "bytes_per_sec", "dst_port", "dst_port_class", "src_port_class",
                "src_private", "dst_private"]
PROTO_COLUMNS = [f"proto_{p}" for p in PROTOS] + ["proto_other"]
STATE_COLUMNS = [f"state_{s}" for s in STATES] + ["state_other"]
SERVICE_COLUMNS = [f"service_{s}" for s in SERVICES] + ["service_none", "service_other"]
HISTORY_COLUMNS = ["hist_len"] + [f"hist_{c}" for c in HIST_CHARS]
CONTEXT_COLUMNS = ["ctx_src_flows", "ctx_src_dst_hosts", "ctx_src_dst_ports", "ctx_src_s0_frac",
                   "ctx_dst_flows", "ctx_dst_src_hosts"]
FEATURE_COLUMNS = (BASE_COLUMNS + PROTO_COLUMNS + STATE_COLUMNS + SERVICE_COLUMNS + HISTORY_COLUMNS
                   + CONTEXT_COLUMNS)
META_COLUMNS = ["scenario", "ts", "y", "label", "attack_type", "src_ip", "dst_ip"]

FEATURE_DOC = {
    "duration": "flow duration (s)", "orig_bytes": "payload bytes sent by originator",
    "resp_bytes": "payload bytes sent by responder", "orig_pkts": "packets from originator",
    "resp_pkts": "packets from responder", "orig_ip_bytes": "IP-level bytes from originator",
    "resp_ip_bytes": "IP-level bytes from responder", "missed_bytes": "bytes missed by the sensor",
    "bytes_ratio": "(orig_bytes+1)/(resp_bytes+1)", "pkts_ratio": "(orig_pkts+1)/(resp_pkts+1)",
    "orig_bytes_per_pkt": "orig_bytes / orig_pkts", "resp_bytes_per_pkt": "resp_bytes / resp_pkts",
    "bytes_per_sec": "(orig_bytes+resp_bytes)/duration, empty if duration is 0",
    "dst_port": "destination port", "dst_port_class": "0 well-known (<1024), 1 registered (<49152), 2 dynamic",
    "src_port_class": "same classes for the source port", "src_private": "1 if source IP is private/internal",
    "dst_private": "1 if destination IP is private/internal",
    "hist_len": "length of the Zeek connection history string",
    **{f"hist_{c}": f"count of '{c}' in history ({'originator' if c.isupper() else 'responder'} side)" for c in HIST_CHARS},
    "ctx_src_flows": "flows from the same source in the same 60 s window",
    "ctx_src_dst_hosts": "distinct destination hosts contacted by the source in the window (scan signal)",
    "ctx_src_dst_ports": "distinct destination ports contacted by the source in the window",
    "ctx_src_s0_frac": "fraction of the source's flows in the window with state S0 (no reply)",
    "ctx_dst_flows": "flows towards the same destination in the window",
    "ctx_dst_src_hosts": "distinct sources contacting the destination in the window (DDoS signal)",
}
for _c in PROTO_COLUMNS + STATE_COLUMNS + SERVICE_COLUMNS:
    FEATURE_DOC[_c] = "one-hot " + _c.split("_", 1)[0] + " = " + _c.split("_", 1)[1]


def _num(df: pd.DataFrame, col: str) -> pd.Series:
    return df[col].astype("float64")


def _port_class(p: pd.Series) -> pd.Series:
    out = pd.Series(np.where(p < 1024, 0.0, np.where(p < 49152, 1.0, 2.0)), index=p.index)
    return out.where(p.notna())


def _history_features(h: pd.Series) -> pd.DataFrame:
    uniq = pd.Series(h.dropna().unique(), dtype=object)
    table = pd.DataFrame({"hist_len": uniq.str.len().astype("float64"),
                          **{f"hist_{c}": uniq.str.count(c).astype("float64") for c in HIST_CHARS}})
    table.index = pd.Index(uniq)
    out = table.reindex(pd.Index(h.astype(object)))
    out.index = h.index
    return out


def _one_hot(s: pd.Series, known: list[str], prefix: str, none_name: str | None = None) -> pd.DataFrame:
    s = s.astype(object)
    out = {}
    for k in known:
        out[f"{prefix}_{k}"] = (s == k).astype("float64")
    isna = s.isna()
    other = (~s.isin(known)) & ~isna
    if none_name:
        out[f"{prefix}_{none_name}"] = isna.astype("float64")
        out[f"{prefix}_other"] = other.astype("float64")
    else:
        out[f"{prefix}_other"] = (other | isna).astype("float64")
    return pd.DataFrame(out, index=s.index)


def add_context(df: pd.DataFrame, window: int) -> pd.DataFrame:
    """Per-window behaviour of the flow's source and destination (positional, index-independent)."""
    t = pd.DataFrame({
        "w": (df["ts"].to_numpy() // window).astype("int64"),
        "s": pd.factorize(df["orig_h"])[0], "d": pd.factorize(df["resp_h"])[0],
        "p": df["resp_p"].fillna(-1).to_numpy().astype("int64"),
        "s0": (df["conn_state"].astype(object) == "S0").to_numpy().astype("float64"),
    })
    a = t.groupby(["s", "w"], sort=False).agg(ctx_src_flows=("d", "size"), ctx_src_s0_frac=("s0", "mean"))
    a["ctx_src_dst_hosts"] = t[["s", "w", "d"]].drop_duplicates().groupby(["s", "w"], sort=False).size()
    a["ctx_src_dst_ports"] = t[["s", "w", "p"]].drop_duplicates().groupby(["s", "w"], sort=False).size()
    b = t.groupby(["d", "w"], sort=False).agg(ctx_dst_flows=("s", "size"))
    b["ctx_dst_src_hosts"] = t[["d", "w", "s"]].drop_duplicates().groupby(["d", "w"], sort=False).size()
    left = t[["s", "w"]].join(a, on=["s", "w"])
    right = t[["d", "w"]].join(b, on=["d", "w"])
    out = pd.concat([left[["ctx_src_flows", "ctx_src_dst_hosts", "ctx_src_dst_ports", "ctx_src_s0_frac"]],
                     right[["ctx_dst_flows", "ctx_dst_src_hosts"]]], axis=1)
    return out.astype("float64")


def build_features(df: pd.DataFrame, context: bool = True, window: int = 60) -> pd.DataFrame:
    """processed flows -> metadata columns + FEATURE_COLUMNS (float32)."""
    df = df.reset_index(drop=True)
    ob, rb, op, rp = (_num(df, c) for c in ("orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts"))
    dur = _num(df, "duration")
    f = pd.DataFrame({
        "duration": dur, "orig_bytes": ob, "resp_bytes": rb, "orig_pkts": op, "resp_pkts": rp,
        "orig_ip_bytes": _num(df, "orig_ip_bytes"), "resp_ip_bytes": _num(df, "resp_ip_bytes"),
        "missed_bytes": _num(df, "missed_bytes"),
        "bytes_ratio": (ob + 1) / (rb + 1), "pkts_ratio": (op + 1) / (rp + 1),
        "orig_bytes_per_pkt": (ob / op).where(op > 0), "resp_bytes_per_pkt": (rb / rp).where(rp > 0),
        "bytes_per_sec": ((ob + rb) / dur).where(dur > 0),
        "dst_port": _num(df, "resp_p"), "dst_port_class": _port_class(_num(df, "resp_p")),
        "src_port_class": _port_class(_num(df, "orig_p")),
    })
    for col, name in (("orig_h", "src_private"), ("resp_h", "dst_private")):
        uniq = {ip: float(is_private(ip)) for ip in df[col].dropna().unique()}
        f[name] = df[col].astype(object).map(uniq)
    f = pd.concat([f, _one_hot(df["proto"], PROTOS, "proto"), _one_hot(df["conn_state"], STATES, "state"),
                   _one_hot(df["service"], SERVICES, "service", none_name="none"),
                   _history_features(df["history"])], axis=1)
    if context:
        f = pd.concat([f, add_context(df, window)], axis=1)
    else:
        for c in CONTEXT_COLUMNS:
            f[c] = np.nan
    f = f[FEATURE_COLUMNS].astype("float32")
    meta = pd.DataFrame({
        "scenario": df["scenario"].astype(object), "ts": df["ts"].astype("float64"),
        "y": df["is_malicious"].astype("int8"), "label": df["label"].astype(object),
        "attack_type": df["detailed_label"].astype(object),
        "src_ip": df["orig_h"].astype(object), "dst_ip": df["resp_h"].astype(object)})
    return pd.concat([meta, f], axis=1)


def feature_dictionary() -> dict:
    return {"features": {c: FEATURE_DOC.get(c, "") for c in FEATURE_COLUMNS},
            "metadata_not_features": META_COLUMNS,
            "notes": ["missing values are kept as empty in the export; training fills them with -1",
                      "context features use a window that includes later flows (offline use only)"]}


def export_features(processed: Path, out_dir: Path, scenario: str | None = None, context: bool = True,
                    window: int = 60, fmt: str = "parquet") -> list[dict]:
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = []
    for f in list_flow_files(processed, scenario):
        chunks = list(iter_flow_chunks(f, 500_000, columns=READ_COLS))
        if not chunks:
            continue
        df = pd.concat(chunks, ignore_index=True)
        feats = build_features(df, context, window)
        path = out_dir / f"{f.stem}.{fmt}"
        if fmt == "csv":
            feats.to_csv(path, index=False)
        else:
            feats.to_parquet(path, index=False)
        summary.append({"scenario": f.stem, "rows": len(feats), "malicious": int(feats["y"].sum()),
                        "file": path.name})
        print(f"{f.stem}: {len(feats):,} rows ({int(feats['y'].sum()):,} malicious) -> {path.name}")
    (out_dir / "feature_dictionary.json").write_text(json.dumps(feature_dictionary(), indent=2), encoding="utf-8")
    (out_dir / "features_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", type=Path, default=config.PROCESSED_DIR)
    ap.add_argument("--output", type=Path)
    ap.add_argument("--scenario")
    ap.add_argument("--format", choices=["parquet", "csv"], default="parquet")
    ap.add_argument("--window", type=int, default=60)
    ap.add_argument("--no-context", action="store_true")
    a = ap.parse_args(argv)
    out = a.output or a.input / "ml" / "features"
    s = export_features(a.input, out, a.scenario, not a.no_context, a.window, a.format)
    if not s:
        print("no flow files found - run `make ingest` first")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
