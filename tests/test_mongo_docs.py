"""No database needed: checks document shape and that every doc is BSON-encodable."""
import bson
import pytest

from iot23.ingest.parse_conn_log import process_file
from iot23.mongo import queries, schema
from iot23.mongo.load import iter_flow_chunks, to_docs

PROV = {"source_file": "x", "sha256": "abc", "parser_version": "1", "run_id": "r"}


@pytest.fixture(params=["csv", "parquet"])
def docs(request, raw_tree, tmp_path):
    from datetime import datetime, timezone
    root, f = raw_tree
    out = tmp_path / "out"
    process_file(f, root, out, fmt=request.param)
    path = out / "flows" / f"CTU-IoT-Malware-Capture-9-1.{request.param}"
    prov = {**PROV, "ingested_at": datetime.now(timezone.utc)}
    return [d for ch in iter_flow_chunks(path, 3) for d in to_docs(ch, prov)]


def test_docs_are_bson_encodable_and_nested(docs):
    assert len(docs) == 7  # single chunk: duplicate CAAA1 dropped in-chunk
    for d in docs:
        bson.encode(d)                                  # fails on numpy / pandas scalar types
    d = next(x for x in docs if x["uid"] == "CAAA1")
    assert d["_id"] == "CTU-IoT-Malware-Capture-9-1:CAAA1"
    assert d["src"] == {"ip": "192.168.100.103", "port": 51524}
    assert d["dst"]["port"] == 23 and d["proto"] == "tcp"
    assert d["label"] == "Malicious" and d["is_malicious"] is True
    assert d["attack_type"] == "PartOfAHorizontalPortScan"
    assert d["orig"] == {"bytes": 0, "pkts": 3, "ip_bytes": 180}
    assert d["ts"].tzinfo is not None and d["prov"]["row_no"] == 0
    assert type(d["duration"]) is float and type(d["src"]["port"]) is int


def test_null_fields_are_omitted(docs):
    benign = next(x for x in docs if x["uid"] == "CAAA2")
    assert "duration" not in benign and "attack_type" not in benign
    assert "bytes" not in benign["orig"] and benign["service"] == "dns"
    assert benign["is_malicious"] is False
    sport_bad = next(x for x in docs if x["uid"] == "CAAA8")
    assert "port" not in sport_bad["src"]


def test_pipelines_are_valid_json_shaped():
    for name, fn in queries.QUERIES.items():
        p = fn(scenario="S")
        assert isinstance(p, list) and all(len(s) == 1 for s in p), name
        bson.encode({"p": p})
    assert queries.flows_over_time(unit="minute")[0]["$group"]["_id"]["$dateTrunc"]["unit"] == "minute"


def test_schema_definitions():
    names = [n for n, *_ in schema.INDEXES]
    assert len(names) == len(set(names))
    props = schema.FLOW_VALIDATOR["$jsonSchema"]["properties"]
    assert props["label"]["enum"] == ["Benign", "Malicious"]
    bson.encode({"v": schema.FLOW_VALIDATOR})
