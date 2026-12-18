"""Cypher queries over the communication graph.

Usage::

    python -m iot23.graph.queries list
    python -m iot23.graph.queries run summary
    python -m iot23.graph.queries run port_scanners --scenario CTU-IoT-Malware-Capture-1-1 --p min_targets=50
    python -m iot23.graph.queries run host_neighborhood --scenario CTU-IoT-Malware-Capture-1-1 --p ip=192.168.100.103

Each query is ``Query(cypher, doc, defaults)``; ``$params`` not given on the command line fall back
to ``defaults``. The dashboard can import ``QUERIES`` / ``run_query`` directly.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from dataclasses import dataclass, field

from iot23 import config


@dataclass
class Query:
    cypher: str
    doc: str
    defaults: dict = field(default_factory=dict)
    needs_scenario: bool = True


QUERIES: dict[str, Query] = {
    "summary": Query("""
        MATCH (h:Host)
        RETURN h.scenario AS scenario, count(h) AS hosts,
               sum(CASE WHEN h.private THEN 1 ELSE 0 END) AS private_hosts,
               sum(CASE WHEN h.sent_malicious THEN 1 ELSE 0 END) AS hosts_sending_malicious
        ORDER BY scenario""",
        "Hosts per scenario, internal hosts, and hosts that sent malicious flows", needs_scenario=False),

    "top_fanout": Query("""
        MATCH (h:Host {scenario: $scenario})
        RETURN h.ip AS ip, h.private AS private, h.out_peers AS distinct_targets,
               h.out_flows AS flows, h.out_malicious AS malicious_flows
        ORDER BY distinct_targets DESC LIMIT $limit""",
        "Hosts contacting the most distinct hosts (scanners, botnet members)", {"limit": 10}),

    "top_fanin": Query("""
        MATCH (h:Host {scenario: $scenario})
        RETURN h.ip AS ip, h.private AS private, h.in_peers AS distinct_sources,
               h.in_flows AS flows, h.in_malicious AS malicious_flows
        ORDER BY distinct_sources DESC LIMIT $limit""",
        "Hosts contacted by the most distinct hosts (DDoS victims, C&C servers)", {"limit": 10}),

    "port_scanners": Query("""
        MATCH (s:Host {scenario: $scenario})-[r:FLOWS_TO]->(t:Host)
        WITH s, r.proto AS proto, r.port AS port, count(DISTINCT t) AS targets, sum(r.flows) AS flows,
             sum(CASE WHEN r.label = 'Malicious' THEN r.flows ELSE 0 END) AS malicious
        WHERE targets >= $min_targets
        RETURN s.ip AS scanner, proto, port, targets, flows, malicious
        ORDER BY targets DESC LIMIT $limit""",
        "Horizontal scans: one source hitting the same port on many hosts", {"min_targets": 20, "limit": 20}),

    "vertical_scans": Query("""
        MATCH (s:Host {scenario: $scenario})-[r:FLOWS_TO]->(t:Host)
        WITH s, t, count(DISTINCT r.port) AS ports, sum(r.flows) AS flows
        WHERE ports >= $min_ports
        RETURN s.ip AS scanner, t.ip AS target, ports, flows
        ORDER BY ports DESC LIMIT $limit""",
        "Vertical scans: one source probing many ports on one host", {"min_ports": 20, "limit": 20}),

    "infected_devices": Query("""
        MATCH (h:Host {scenario: $scenario, private: true})
        WHERE h.sent_malicious
        RETURN h.ip AS device, h.out_malicious AS malicious_flows, h.out_flows AS flows,
               round(100.0 * h.out_malicious / h.out_flows, 1) AS pct_malicious, h.out_peers AS targets
        ORDER BY malicious_flows DESC LIMIT $limit""",
        "Internal devices that sent malicious traffic", {"limit": 20}),

    "cc_candidates": Query("""
        MATCH (a:Host {scenario: $scenario, private: true})-[r:FLOWS_TO]->(b:Host {private: false})
        WHERE r.attack_type STARTS WITH 'C&C'
        RETURN a.ip AS device, b.ip AS server, sum(r.flows) AS flows, collect(DISTINCT r.port) AS ports,
               collect(DISTINCT r.attack_type) AS attack_types,
               min(r.first_seen) AS first_seen, max(r.last_seen) AS last_seen
        ORDER BY flows DESC LIMIT $limit""",
        "Internal device -> external server pairs labelled command-and-control", {"limit": 20}),

    "external_servers": Query("""
        MATCH (a:Host {scenario: $scenario, private: true})-[r:FLOWS_TO]->(b:Host {private: false})
        WITH b, count(DISTINCT a) AS devices, sum(r.flows) AS flows,
             sum(CASE WHEN r.label = 'Malicious' THEN r.flows ELSE 0 END) AS malicious
        WHERE devices >= $min_devices
        RETURN b.ip AS server, devices, flows, malicious
        ORDER BY malicious DESC, devices DESC LIMIT $limit""",
        "External servers contacted by internal devices, ranked by malicious flows", {"min_devices": 1, "limit": 20}),

    "propagation_paths": Query("""
        MATCH (a:Host {scenario: $scenario})-[r1:FLOWS_TO {label: 'Malicious'}]->(b:Host {private: true})
              -[r2:FLOWS_TO {label: 'Malicious'}]->(c:Host)
        WHERE a <> c AND r1.first_seen <= r2.first_seen
        RETURN a.ip AS source, b.ip AS pivot, c.ip AS target, r1.attack_type AS first_attack,
               r2.attack_type AS second_attack, r1.first_seen AS t1, r2.first_seen AS t2
        ORDER BY t1 LIMIT $limit""",
        "Time-ordered malicious chains a -> b -> c through an internal pivot (lateral movement)", {"limit": 20}),

    "degree_profile": Query("""
        MATCH (h:Host {scenario: $scenario})
        RETURN h.sent_malicious AS sends_malicious, count(h) AS hosts, avg(h.out_peers) AS avg_targets,
               percentileCont(h.out_peers, 0.95) AS p95_targets, max(h.out_peers) AS max_targets
        ORDER BY sends_malicious""",
        "Fan-out profile of hosts that do / do not send malicious traffic"),

    "host_neighborhood": Query("""
        MATCH (h:Host {scenario: $scenario, ip: $ip})-[r:FLOWS_TO]-(n:Host)
        RETURN startNode(r).ip AS src, endNode(r).ip AS dst, r.proto AS proto, r.port AS port,
               r.label AS label, r.attack_type AS attack_type, r.flows AS flows
        ORDER BY flows DESC LIMIT $limit""",
        "All edges around one host (ego network)", {"limit": 50, "ip": None}),

    "top_pagerank": Query("""
        MATCH (h:Host {scenario: $scenario}) WHERE h.pagerank IS NOT NULL
        RETURN h.ip AS ip, h.private AS private, h.pagerank AS pagerank, h.in_peers AS in_peers,
               h.out_peers AS out_peers, h.sent_malicious AS sent_malicious
        ORDER BY pagerank DESC LIMIT $limit""",
        "Most central hosts (run `make graph-gds` first)", {"limit": 10}),

    "communities": Query("""
        MATCH (h:Host {scenario: $scenario}) WHERE h.community IS NOT NULL
        RETURN h.community AS community, count(h) AS hosts,
               sum(CASE WHEN h.sent_malicious THEN 1 ELSE 0 END) AS malicious_senders,
               sum(CASE WHEN h.private THEN 1 ELSE 0 END) AS private_hosts
        ORDER BY hosts DESC LIMIT $limit""",
        "Louvain communities and how many malicious senders each contains (run `make graph-gds` first)", {"limit": 10}),
}


def params_used(cypher: str) -> set[str]:
    return set(re.findall(r"\$([A-Za-z_]\w*)", cypher))


def run_query(driver, name: str, **params) -> list[dict]:
    q = QUERIES[name]
    merged = {**q.defaults, **{k: v for k, v in params.items() if v is not None}}
    missing = [p for p in params_used(q.cypher) if merged.get(p) is None]
    if missing:
        raise ValueError(f"query '{name}' needs parameter(s): {', '.join(sorted(missing))}")
    with driver.session() as s:
        return [rec.data() for rec in s.run(q.cypher, **merged)]


def _coerce(v: str):
    for cast in (int, float):
        try:
            return cast(v)
        except ValueError:
            pass
    return {"true": True, "false": False}.get(v.lower(), v)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    r = sub.add_parser("run")
    r.add_argument("name", choices=sorted(QUERIES))
    r.add_argument("--scenario")
    r.add_argument("--p", action="append", default=[], metavar="KEY=VALUE", help="extra query parameter")
    r.add_argument("--show-cypher", action="store_true")
    a = ap.parse_args(argv)

    if a.cmd == "list":
        for n, q in QUERIES.items():
            print(f"{n:20s} {q.doc}")
        return 0
    params = dict(kv.split("=", 1) for kv in a.p)
    params = {k: _coerce(v) for k, v in params.items()}
    if a.scenario:
        params["scenario"] = a.scenario
    if a.show_cypher:
        print(QUERIES[a.name].cypher)
    from neo4j import GraphDatabase
    with GraphDatabase.driver(config.NEO4J_URI, auth=(config.NEO4J_USER, config.NEO4J_PASSWORD)) as d:
        t0 = time.perf_counter()
        rows = run_query(d, a.name, **params)
        dt = time.perf_counter() - t0
    for row in rows:
        print(json.dumps(row, default=str))
    print(f"-- {len(rows)} rows in {dt:.2f}s", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
