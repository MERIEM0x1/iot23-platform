"""Neo4j layer without a Neo4j server: aggregation, row building, batching, query parameters."""
import re
from datetime import timezone

import pandas as pd
import pytest

from iot23.graph import aggregate, gds, load, queries
from iot23.ingest.parse_conn_log import process_file

SC = "CTU-IoT-Malware-Capture-9-1"


@pytest.fixture
def flows_csv(raw_tree, tmp_path):
    root, f = raw_tree
    out = tmp_path / "out"
    process_file(f, root, out, fmt="csv")
    return out / "flows" / f"{SC}.csv"


def test_aggregation_is_independent_of_chunk_size(flows_csv):
    a = aggregate.aggregate_file(flows_csv, chunk_rows=2, flush_rows=3)   # many partial merges
    b = aggregate.aggregate_file(flows_csv, chunk_rows=1000)
    key = aggregate.KEY
    pd.testing.assert_frame_equal(a.sort_values(key).reset_index(drop=True),
                                  b.sort_values(key).reset_index(drop=True))
    assert a["flows"].sum() == 7                       # 7 kept flows in the fixture


def test_rows_are_pure_and_neo4j_ready(flows_csv):
    rows = list(aggregate.rows_from_files(SC, flows_csv))
    assert all(r["label"] in ("Benign", "Malicious") for r in rows)
    mal = [r for r in rows if r["label"] == "Malicious" and r["attack_type"]]
    assert mal and mal[0]["attack_type"] == "PartOfAHorizontalPortScan"
    assert mal[0]["src_private"] is True and mal[0]["dst_private"] is False   # 192.168.x -> 65.x
    assert mal[0]["first_seen"].tzinfo is timezone.utc
    assert len({(r["src"], r["dst"], r["k"]) for r in rows}) == len(rows)   # edge identity is unique
    assert all(isinstance(r["flows"], int) for r in rows)
    # unknown port -> None (sentinel -1 never leaks into the database)
    assert all(r["port"] is None or r["port"] >= 0 for r in rows)


def test_make_row_sentinels():
    r = aggregate.make_row("S", "10.0.0.1", "8.8.8.8", "udp", -1, "Benign", "", 3, None, 5, 1.5, 2.5)
    assert r["port"] is None and r["attack_type"] is None and r["bytes_out"] == 0
    assert r["k"] == "udp||Benign|" and r["src_private"] and not r["dst_private"]
    assert aggregate.is_private("not-an-ip") is False


class FakeTx:
    def __init__(self, log): self.log = log
    def run(self, q, **p):
        self.log.append((q, p)); return self
    def consume(self): return None


class FakeSession:
    def __init__(self, log): self.log = log
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def execute_write(self, fn): return fn(FakeTx(self.log))
    def run(self, q, **p):
        self.log.append((q, p))
        class R:
            def consume(s): return None
            def single(s): return {"hosts": 4, "edges": 7}
        return R()


class FakeDriver:
    def __init__(self): self.log = []
    def session(self): return FakeSession(self.log)


def test_load_scenario_batches_and_verifies(flows_csv):
    d = FakeDriver()
    rows = list(aggregate.rows_from_files(SC, flows_csv))
    res = load.load_scenario(d, SC, iter(rows), {"sha256": "x", "rows_kept": 7}, batch_size=2)
    loads = [(q, p) for q, p in d.log if q is load.LOAD_EDGES]
    assert sum(len(p["rows"]) for _, p in loads) == len(rows) == res["edge_rows"]
    assert all(len(p["rows"]) <= 2 for _, p in loads)
    assert any("MERGE (sc:Scenario" in q for q, _ in d.log)
    assert sum("IN TRANSACTIONS" in q for q, _ in d.log) == 3          # the 3 host-stat statements
    assert res["verified"] is False                                    # fake reports 7 edges != len(rows)


def test_batched():
    assert list(load.batched(range(5), 2)) == [[0, 1], [2, 3], [4]]
    assert list(load.batched([], 3)) == []


def test_mongo_pipeline_shape():
    p = aggregate.mongo_edge_pipeline("S")
    assert p[0] == {"$match": {"scenario": "S"}}
    assert p[1]["$group"]["_id"].keys() == {"src", "dst", "proto", "port", "label", "attack"}


def test_every_cypher_parameter_is_supplied():
    """Typos like $min_target vs $min_targets would only fail at runtime otherwise."""
    for name, q in queries.QUERIES.items():
        used = queries.params_used(q.cypher)
        supplied = set(q.defaults) | ({"scenario"} if q.needs_scenario else set())
        assert used <= supplied, f"{name}: unsupplied {used - supplied}"
        if q.needs_scenario:
            assert "scenario" in used, name
        assert q.cypher.count("(") == q.cypher.count(")") and q.cypher.count("{") == q.cypher.count("}"), name
        assert q.cypher.count("[") == q.cypher.count("]"), name


def test_run_query_requires_parameters():
    d = FakeDriver()
    with pytest.raises(ValueError, match="ip"):
        queries.run_query(d, "host_neighborhood", scenario="S")


def test_statements_are_balanced_and_gds_names():
    for stmt in load.SCHEMA_STATEMENTS + load.HOST_STATS + [load.LOAD_EDGES, gds.PROJECT]:
        assert stmt.count("(") == stmt.count(")") and stmt.count("{") == stmt.count("}")
    assert re.fullmatch(r"[A-Za-z0-9_]+", gds.graph_name("CTU-IoT-Malware-Capture-1-1", "d"))
