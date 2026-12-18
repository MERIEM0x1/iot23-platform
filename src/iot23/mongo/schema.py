"""MongoDB schema: collections, $jsonSchema validator and indexes.

Collections
-----------
flows           one document per network flow (the big one)
scenarios       one document per IoT-23 capture (quality summary + provenance hash)
ingestion_runs  one document per loader run (throughput, errors) - used for benchmarks

Flow document (absent / null fields are omitted to save space)::

    {
      _id: "CTU-IoT-Malware-Capture-1-1:CdZ3xK2",     # scenario:uid -> natural dedup key
      scenario, uid, ts: ISODate,
      src: {ip, port}, dst: {ip, port},
      proto, service, conn_state, history, duration,
      orig: {bytes, pkts, ip_bytes}, resp: {bytes, pkts, ip_bytes},
      missed_bytes, local_orig, local_resp, tunnel_parents,
      label: "Benign" | "Malicious", is_malicious: bool, attack_type,
      prov: {source_file, sha256, row_no, parser_version, ingested_at, run_id}
    }
"""
from __future__ import annotations

import time

FLOWS = "flows"
SCENARIOS = "scenarios"
RUNS = "ingestion_runs"

_INT = ["int", "long"]
_ENDPOINT = {
    "bsonType": "object",
    "required": ["ip"],
    "properties": {
        "ip": {"bsonType": "string"},
        "port": {"bsonType": _INT, "minimum": 0, "maximum": 65535},
    },
}
_SIDE = {
    "bsonType": "object",
    "properties": {
        "bytes": {"bsonType": _INT, "minimum": 0},
        "pkts": {"bsonType": _INT, "minimum": 0},
        "ip_bytes": {"bsonType": _INT, "minimum": 0},
    },
}

FLOW_VALIDATOR = {
    "$jsonSchema": {
        "bsonType": "object",
        "required": ["_id", "scenario", "uid", "ts", "src", "dst", "proto",
                     "label", "is_malicious", "prov"],
        "properties": {
            "_id": {"bsonType": "string"},
            "scenario": {"bsonType": "string"},
            "uid": {"bsonType": "string"},
            "ts": {"bsonType": "date"},
            "src": _ENDPOINT,
            "dst": _ENDPOINT,
            "proto": {"bsonType": "string"},
            "service": {"bsonType": "string"},
            "conn_state": {"bsonType": "string"},
            "history": {"bsonType": "string"},
            "duration": {"bsonType": ["double", "int", "long"], "minimum": 0},
            "orig": _SIDE,
            "resp": _SIDE,
            "missed_bytes": {"bsonType": _INT, "minimum": 0},
            "local_orig": {"bsonType": "bool"},
            "local_resp": {"bsonType": "bool"},
            "tunnel_parents": {"bsonType": "string"},
            "label": {"enum": ["Benign", "Malicious"]},
            "is_malicious": {"bsonType": "bool"},
            "attack_type": {"bsonType": "string"},
            "prov": {
                "bsonType": "object",
                "required": ["source_file", "row_no", "ingested_at"],
                "properties": {
                    "source_file": {"bsonType": "string"},
                    "sha256": {"bsonType": "string"},
                    "row_no": {"bsonType": _INT, "minimum": 0},
                    "parser_version": {"bsonType": "string"},
                    "ingested_at": {"bsonType": "date"},
                    "run_id": {"bsonType": "string"},
                },
            },
        },
    }
}

# name, keys, options, why
INDEXES = [
    ("ix_scenario_ts", [("scenario", 1), ("ts", 1)], {},
     "per-capture time windows, timelines, replay in time order"),
    ("ix_ts", [("ts", 1)], {},
     "time-range scans across all captures"),
    ("ix_src_ip_ts", [("src.ip", 1), ("ts", 1)], {},
     "everything a host sent, in time order (top talkers, host profiles)"),
    ("ix_dst_ip_ts", [("dst.ip", 1), ("ts", 1)], {},
     "everything a host received (victims, C&C servers)"),
    ("ix_label_attack", [("label", 1), ("attack_type", 1)], {},
     "class balance and per-attack-type filters"),
    ("ix_proto_dstport", [("proto", 1), ("dst.port", 1)], {},
     "service / port analysis"),
    ("ix_attackers_partial", [("src.ip", 1), ("attack_type", 1)],
     {"partialFilterExpression": {"is_malicious": True}},
     "small index limited to malicious flows (a minority in most captures)"),
]


def ensure_flows_collection(db, validator: bool = True, drop: bool = False) -> None:
    if drop:
        db.drop_collection(FLOWS)
    if FLOWS in db.list_collection_names():
        return
    if validator:
        db.create_collection(FLOWS, validator=FLOW_VALIDATOR,
                             validationLevel="strict", validationAction="error")
    else:
        db.create_collection(FLOWS)


def create_indexes(db) -> dict[str, float]:
    """Create all secondary indexes. Returns {index_name: seconds}."""
    coll, timings = db[FLOWS], {}
    for name, keys, opts, _why in INDEXES:
        t0 = time.perf_counter()
        coll.create_index(keys, name=name, **opts)
        timings[name] = round(time.perf_counter() - t0, 3)
    db[SCENARIOS].create_index([("label_counts.Malicious", -1)], name="ix_scen_malicious")
    db[RUNS].create_index([("started_at", -1)], name="ix_runs_started")
    return timings


def drop_secondary_indexes(db) -> list[str]:
    coll = db[FLOWS]
    dropped = [n for n in coll.index_information() if n != "_id_"]
    for n in dropped:
        coll.drop_index(n)
    return dropped
