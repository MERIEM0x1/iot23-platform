"""Build the Neo4j communication graph, one scenario at a time.

Model
-----
(:Host {id, ip, scenario, private, out_flows, out_malicious, out_peers, in_flows, ...})
(:Host)-[:FLOWS_TO {k, scenario, proto, port, label, attack_type, flows, bytes_out, bytes_in,
                    first_seen, last_seen}]->(:Host)
(:Scenario {name, sha256, rows_kept, ...})

A host is unique per (scenario, ip): the same private address (e.g. 192.168.100.103) is a
different device in each capture, so merging them across captures would create fake links.

Usage::

    python -m iot23.graph.load                     # every scenario, edges aggregated by MongoDB
    python -m iot23.graph.load --source files      # aggregate the processed files instead
    python -m iot23.graph.load --scenario Capture-1-1 --drop
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path

from iot23 import config
from iot23.flows_io import list_flow_files
from iot23.graph import aggregate

SCHEMA_STATEMENTS = [
    "CREATE CONSTRAINT host_id IF NOT EXISTS FOR (h:Host) REQUIRE h.id IS UNIQUE",
    "CREATE CONSTRAINT scenario_name IF NOT EXISTS FOR (s:Scenario) REQUIRE s.name IS UNIQUE",
    "CREATE INDEX host_scenario IF NOT EXISTS FOR (h:Host) ON (h.scenario)",
    "CREATE INDEX host_ip IF NOT EXISTS FOR (h:Host) ON (h.ip)",
    "CREATE INDEX flows_to_label IF NOT EXISTS FOR ()-[r:FLOWS_TO]-() ON (r.label)",
    "CREATE INDEX flows_to_scenario IF NOT EXISTS FOR ()-[r:FLOWS_TO]-() ON (r.scenario)",
]

LOAD_EDGES = """
UNWIND $rows AS row
MERGE (s:Host {id: row.scenario + '|' + row.src})
  ON CREATE SET s.ip = row.src, s.scenario = row.scenario, s.private = row.src_private
MERGE (t:Host {id: row.scenario + '|' + row.dst})
  ON CREATE SET t.ip = row.dst, t.scenario = row.scenario, t.private = row.dst_private
MERGE (s)-[r:FLOWS_TO {k: row.k}]->(t)
SET r.scenario = row.scenario, r.proto = row.proto, r.port = row.port, r.label = row.label,
    r.attack_type = row.attack_type, r.flows = row.flows, r.bytes_out = row.bytes_out,
    r.bytes_in = row.bytes_in, r.first_seen = row.first_seen, r.last_seen = row.last_seen
"""

SCENARIO_NODE = "MERGE (sc:Scenario {name: $name}) SET sc += $props"

DELETE_SCENARIO = [
    "MATCH (h:Host {scenario: $scenario}) CALL { WITH h DETACH DELETE h } IN TRANSACTIONS OF 5000 ROWS",
    "MATCH (sc:Scenario {name: $scenario}) DELETE sc",
]

# Per-host statistics (stored on the node so queries and the ML export can read them cheaply).
HOST_STATS = [
    """MATCH (h:Host {scenario: $scenario})
       CALL { WITH h
              SET h.out_flows = 0, h.out_malicious = 0, h.out_peers = 0,
                  h.in_flows = 0, h.in_malicious = 0, h.in_peers = 0, h.sent_malicious = false
       } IN TRANSACTIONS OF 10000 ROWS""",
    """MATCH (h:Host {scenario: $scenario})
       CALL { WITH h
              MATCH (h)-[r:FLOWS_TO]->(t)
              WITH h, sum(r.flows) AS f, sum(CASE WHEN r.label = 'Malicious' THEN r.flows ELSE 0 END) AS m,
                   count(DISTINCT t) AS peers
              SET h.out_flows = f, h.out_malicious = m, h.out_peers = peers, h.sent_malicious = m > 0
       } IN TRANSACTIONS OF 5000 ROWS""",
    """MATCH (h:Host {scenario: $scenario})
       CALL { WITH h
              MATCH (h)<-[r:FLOWS_TO]-(s)
              WITH h, sum(r.flows) AS f, sum(CASE WHEN r.label = 'Malicious' THEN r.flows ELSE 0 END) AS m,
                   count(DISTINCT s) AS peers
              SET h.in_flows = f, h.in_malicious = m, h.in_peers = peers
       } IN TRANSACTIONS OF 5000 ROWS""",
]

COUNTS = """
MATCH (h:Host {scenario: $scenario})
OPTIONAL MATCH (h)-[r:FLOWS_TO]->()
RETURN count(DISTINCT h) AS hosts, count(r) AS edges
"""


def batched(it, n):
    it = iter(it)
    while batch := list(islice(it, n)):
        yield batch


def write_batch(session, rows: list[dict]) -> None:
    session.execute_write(lambda tx: tx.run(LOAD_EDGES, rows=rows).consume())


def ensure_schema(driver) -> None:
    with driver.session() as s:
        for stmt in SCHEMA_STATEMENTS:
            s.run(stmt).consume()


def drop_scenario(driver, scenario: str) -> None:
    with driver.session() as s:
        for stmt in DELETE_SCENARIO:
            s.run(stmt, scenario=scenario).consume()


def compute_host_stats(driver, scenario: str) -> None:
    with driver.session() as s:  # auto-commit: required by CALL {} IN TRANSACTIONS
        for stmt in HOST_STATS:
            s.run(stmt, scenario=scenario).consume()


def load_scenario(driver, scenario: str, rows, quality: dict, batch_size: int, stats: bool = True) -> dict:
    t0 = time.perf_counter()
    n_rows = 0
    with driver.session() as s:
        for batch in batched(rows, batch_size):
            write_batch(s, batch)
            n_rows += len(batch)
    load_s = time.perf_counter() - t0
    props = {k: v for k, v in {
        "sha256": quality.get("sha256"), "rows_kept": quality.get("rows_kept"),
        "ts_min": quality.get("ts_min"), "ts_max": quality.get("ts_max"),
        "edges": n_rows, "loaded_at": datetime.now(timezone.utc),
    }.items() if v is not None}
    with driver.session() as s:
        s.run(SCENARIO_NODE, name=scenario, props=props).consume()
    t1 = time.perf_counter()
    if stats:
        compute_host_stats(driver, scenario)
    stats_s = time.perf_counter() - t1
    with driver.session() as s:
        rec = s.run(COUNTS, scenario=scenario).single()
    hosts, edges = rec["hosts"], rec["edges"]
    # 0 == 0 must not count as success: if the parser kept flows but the source returned no edges,
    # the source (MongoDB / files) is empty or incomplete.
    expected = quality.get("rows_kept") or 0
    warning = (f"source returned NO edges but the parser kept {expected:,} flows - "
               f"is the source (MongoDB flows collection / processed file) complete?"
               if n_rows == 0 and expected > 0 else None)
    return {"scenario": scenario, "edge_rows": n_rows, "hosts": hosts, "edges_in_db": edges,
            "load_seconds": round(load_s, 2), "stats_seconds": round(stats_s, 2),
            "edges_per_sec": round(n_rows / load_s) if load_s else 0,
            "verified": edges == n_rows and warning is None, "warning": warning}


def scenario_names(source: str, processed: Path, db, wanted: str | None) -> list[str]:
    if source == "mongo":
        names = sorted(db["scenarios"].distinct("_id") or db["flows"].distinct("scenario"))
    else:
        names = [f.stem for f in list_flow_files(processed)]
    return [n for n in names if not wanted or wanted in n]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", choices=["mongo", "files"], default="mongo")
    ap.add_argument("--input", type=Path, default=config.PROCESSED_DIR)
    ap.add_argument("--scenario")
    ap.add_argument("--drop", action="store_true", help="delete the scenario's nodes before loading")
    ap.add_argument("--batch-size", type=int, default=5000)
    ap.add_argument("--no-stats", action="store_true", help="skip per-host statistics")
    args = ap.parse_args(argv)

    from neo4j import GraphDatabase
    db = None
    if args.source == "mongo":
        from pymongo import MongoClient
        db = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=5000)[config.MONGO_DB]
    names = scenario_names(args.source, args.input, db, args.scenario)
    if not names:
        print("No scenarios found. Run `make ingest` (and `make mongo` for --source mongo) first.")
        return 1

    # notifications_min_severity="OFF": hides the server's deprecation warnings about CALL {} syntax
    driver = GraphDatabase.driver(config.NEO4J_URI, auth=(config.NEO4J_USER, config.NEO4J_PASSWORD),
                                  notifications_min_severity="OFF")
    results = []
    with driver:
        driver.verify_connectivity()
        ensure_schema(driver)
        for i, name in enumerate(names, 1):
            qf = args.input / "quality" / f"{name}.json"
            quality = json.loads(qf.read_text(encoding="utf-8")) if qf.exists() else {}
            print(f"[{i}/{len(names)}] {name} ...", flush=True)
            if args.drop:
                drop_scenario(driver, name)
            if args.source == "mongo":
                rows = aggregate.rows_from_mongo(name, db)
            else:
                rows = aggregate.rows_from_files(name, list_flow_files(args.input, name)[0])
            r = load_scenario(driver, name, rows, quality, args.batch_size, stats=not args.no_stats)
            print(f"    {r['edge_rows']:,} edges, {r['hosts']:,} hosts, {r['load_seconds']}s "
                  f"({r['edges_per_sec']:,} edges/s) {'OK' if r['verified'] else 'PROBLEM'}")
            if r["warning"]:
                print("    !", r["warning"])
            elif not r["verified"]:
                print(f"    ! edges in Neo4j ({r['edges_in_db']}) differ from edges loaded ({r['edge_rows']})")
            results.append(r)
    (args.input / "graph_load_metrics.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0 if all(r["verified"] for r in results) else 2


if __name__ == "__main__":
    sys.exit(main())
