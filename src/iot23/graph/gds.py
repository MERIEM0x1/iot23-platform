"""Graph algorithms with Neo4j Graph Data Science: PageRank, Louvain communities, WCC.

Per scenario we project a *simple weighted* host graph (parallel FLOWS_TO edges are summed into
one weighted edge), run the algorithms in write mode, store the results on the Host nodes
(`pagerank`, `community`, `component`) and drop the in-memory projection.

Usage::

    python -m iot23.graph.gds --scenario CTU-IoT-Malware-Capture-1-1
    python -m iot23.graph.gds --all

Needs the GDS plugin (enabled in docker-compose.yml). If it is missing the script says so and
the plain Cypher queries keep working.
"""
from __future__ import annotations

import argparse
import re
import sys

from iot23 import config

PROJECT = """
MATCH (s:Host {scenario: $scenario})-[r:FLOWS_TO]->(t:Host)
WITH s, t, sum(r.flows) AS w
RETURN gds.graph.project($name, s, t,
       {relationshipType: 'FLOWS_TO', relationshipProperties: {weight: w}}, $cfg) AS g
"""
DROP = "CALL gds.graph.drop($name, false) YIELD graphName RETURN graphName"
PAGERANK = """CALL gds.pageRank.write($name, {
    writeProperty: 'pagerank',
    relationshipWeightProperty: 'weight',
    maxIterations: 20,
    concurrency: 1
}) YIELD nodePropertiesWritten, ranIterations"""
LOUVAIN = """CALL gds.louvain.write($name, {writeProperty: 'community', relationshipWeightProperty: 'weight'})
             YIELD communityCount, modularity"""
WCC = "CALL gds.wcc.write($name, {writeProperty: 'component'}) YIELD componentCount"


def graph_name(scenario: str, kind: str) -> str:
    return f"hosts_{kind}_" + re.sub(r"[^A-Za-z0-9_]", "_", scenario)


def run_scenario(driver, scenario: str) -> dict:
    out = {"scenario": scenario}
    directed, undirected = graph_name(scenario, "d"), graph_name(scenario, "u")

    with driver.session() as s:
        # Check whether this scenario has Host-to-Host relationships.
        result = s.run(
            """
            MATCH (source:Host {scenario: $scenario})
                  -[r:FLOWS_TO]->(target:Host)
            RETURN count(r) AS relationships
            """,
            scenario=scenario
        ).single()

        relationship_count = result["relationships"]

        # Skip scenarios that cannot produce a graph projection.
        if relationship_count == 0:
            out["status"] = "skipped"
            out["reason"] = "No Host-to-Host FLOWS_TO relationships"
            print(f"Skipping {scenario}: no Host-to-Host relationships.")
            return out

        # Remove old projections if they exist.
        for name in (directed, undirected):
            s.run(DROP, name=name).consume()

        try:
            # 1. Create the directed projection.
            s.run(
                PROJECT,
                scenario=scenario,
                name=directed,
                cfg={}
            ).consume()

            # 2. Run PageRank.
            out["pagerank"] = dict(
                s.run(PAGERANK, name=directed).single()
            )

            # 3. Drop the directed projection before creating another graph.
            s.run(DROP, name=directed).consume()

            # 4. Create the undirected projection.
            s.run(
                PROJECT,
                scenario=scenario,
                name=undirected,
                cfg={"undirectedRelationshipTypes": ["*"]}
            ).consume()

            # 5. Run Louvain and WCC.
            out["louvain"] = dict(
                s.run(LOUVAIN, name=undirected).single()
            )

            out["wcc"] = dict(
                s.run(WCC, name=undirected).single()
            )

            out["status"] = "completed"

        finally:
            # Always clean up temporary projections.
            for name in (directed, undirected):
                s.run(DROP, name=name).consume()
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--scenario")
    g.add_argument("--all", action="store_true")
    a = ap.parse_args(argv)

    from neo4j import GraphDatabase
    from neo4j.exceptions import ClientError
    with GraphDatabase.driver(config.NEO4J_URI, auth=(config.NEO4J_USER, config.NEO4J_PASSWORD)) as d:
        with d.session() as s:
            names = [a.scenario] if a.scenario else [r["n"] for r in s.run(
                "MATCH (sc:Scenario) RETURN sc.name AS n ORDER BY n")]
        for n in names:
            try:
                print(run_scenario(d, n))
            except ClientError as e:
                print(f"GDS error on {n}: {e.message}\n(Is the graph-data-science plugin installed? "
                      f"See NEO4J_PLUGINS in docker-compose.yml)", file=sys.stderr)
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
