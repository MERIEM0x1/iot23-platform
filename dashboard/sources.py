"""Accès aux vraies données pour le dashboard.

Chaque page lit une seule source :
  - MongoDB  : flows et scenarios (requêtes de iot23.mongo.queries)
  - Neo4j    : nœuds Host et relations FLOWS_TO (requêtes de iot23.graph.queries)
  - Redis    : compteurs, HyperLogLog, classements et alertes (iot23.redis_ts.counters)
  - fichiers : rapports qualité, benchmarks et résultats ML écrits par le pipeline dans data/processed

Les connexions ont des délais courts : si un service est arrêté, la page l'indique au lieu de bloquer.
Les résultats sont mis en cache quelques minutes (bouton « Actualiser » dans la barre latérale).
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from iot23 import config  # noqa: E402
from iot23.graph import queries as gq  # noqa: E402
from iot23.mongo import queries as mq  # noqa: E402
from iot23.mongo.schema import FLOWS, SCENARIOS  # noqa: E402
from iot23.redis_ts import counters as rc  # noqa: E402

PROCESSED = config.PROCESSED_DIR
ALL = "Tous les scénarios"
TTL = 300


def fmt_int(n) -> str:
    return f"{int(n):,}".replace(",", " ") if n is not None else "-"


def _short(e: Exception) -> str:
    msg = str(e).split("\n")[0]
    return (msg[:90] + "…") if len(msg) > 90 else msg


def _sc(scenario):
    return None if scenario in (None, ALL) else scenario


# ------------------------------------------------------------------ connexions

@st.cache_resource
def mongo_db():
    from pymongo import MongoClient

    return MongoClient(
        config.MONGO_URI,
        serverSelectionTimeoutMS=10000,
        connectTimeoutMS=10000,
        socketTimeoutMS=600000
    )[config.MONGO_DB]

@st.cache_resource
def neo4j_driver():
    from neo4j import GraphDatabase
    return GraphDatabase.driver(config.NEO4J_URI, auth=(config.NEO4J_USER, config.NEO4J_PASSWORD),
                                connection_timeout=3)


@st.cache_resource
def redis_conn():
    return rc.connect(socket_connect_timeout=2.5, socket_timeout=15)


@st.cache_data(ttl=30, show_spinner=False)
def status() -> dict[str, tuple[str, str]]:
    """{service: (état, détail)} avec état = 'ok' | 'empty' | 'down'."""
    out = {}
    try:
        db = mongo_db()
        db.client.admin.command("ping")
        n = db[FLOWS].estimated_document_count()
        out["MongoDB"] = ("ok", f"{fmt_int(n)} flows") if n else ("empty", "collection flows vide")
    except Exception as e:  # noqa: BLE001
        out["MongoDB"] = ("down", _short(e))
    try:
        d = neo4j_driver()
        d.verify_connectivity()
        with d.session() as s:
            n = s.run("MATCH (h:Host) RETURN count(h) AS n").single()["n"]
        out["Neo4j"] = ("ok", f"{fmt_int(n)} hôtes") if n else ("empty", "graphe vide")
    except Exception as e:  # noqa: BLE001
        out["Neo4j"] = ("down", _short(e))
    try:
        r = redis_conn()
        r.ping()
        scs = _redis_scenarios(r)
        out["Redis"] = ("ok", f"{len(scs)} scénario(s)") if scs else ("empty", "aucun compteur")
    except Exception as e:  # noqa: BLE001
        out["Redis"] = ("down", _short(e))
    return out


# ------------------------------------------------------------------ fichiers du pipeline
def _read_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


@st.cache_data(ttl=60, show_spinner=False)
def quality() -> list[dict]:
    return [q for f in sorted((PROCESSED / "quality").glob("*.json")) if (q := _read_json(f))]


def quality_scenarios() -> list[str]:
    return [q["scenario"] for q in quality()]


@st.cache_data(ttl=60, show_spinner=False)
def bench(name: str):
    """mongo_benchmark.json, mongo_load_metrics.json, graph_load_metrics.json, redis_*.json ..."""
    return _read_json(PROCESSED / name)


@st.cache_data(ttl=60, show_spinner=False)
def ml_runs() -> dict[str, dict]:
    root = PROCESSED / "ml" / "results"
    return {f.parent.name: j for f in sorted(root.glob("*/metrics.json")) if (j := _read_json(f))}


@st.cache_data(ttl=60, show_spinner=False)
def ml_csv(run: str, kind: str, model: str) -> pd.DataFrame | None:
    """kind = confusion | importance | by_attack | by_scenario"""
    f = PROCESSED / "ml" / "results" / run / f"{kind}_{model}.csv"
    if not f.exists():
        return None
    return pd.read_csv(f, index_col=0 if kind == "confusion" else None)


# ------------------------------------------------------------------ MongoDB
@st.cache_data(ttl=TTL, show_spinner="Requête MongoDB…")
def mongo(name: str, scenario=None, **params) -> list[dict]:
    return mq.run_query(mongo_db(), name, scenario=_sc(scenario), **params)


@st.cache_data(ttl=TTL, show_spinner="Comptage des hôtes…")
def mongo_distinct_src(scenario=None) -> int:
    pipe = ([{"$match": {"scenario": _sc(scenario)}}] if _sc(scenario) else []) + [
        {"$group": {"_id": "$src.ip"}}, {"$count": "n"}]
    res = list(mongo_db()[FLOWS].aggregate(pipe, allowDiskUse=True))
    return res[0]["n"] if res else 0


@st.cache_data(ttl=TTL, show_spinner=False)
def mongo_scenarios() -> dict[str, dict]:
    return {d["_id"]: d for d in mongo_db()[SCENARIOS].find({}, {"sha256": 1, "stored_docs": 1, "rows_kept": 1})}


# ------------------------------------------------------------------ Neo4j
def _plain(v):
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return v.iso_format() if hasattr(v, "iso_format") else str(v)


@st.cache_data(ttl=TTL, show_spinner="Requête Neo4j…")
def graph(name: str, **params) -> list[dict]:
    rows = gq.run_query(neo4j_driver(), name, **params)
    return [{k: _plain(v) for k, v in r.items()} for r in rows]


EDGES_CYPHER = """
MATCH (s:Host {scenario: $scenario})-[r:FLOWS_TO]->(t:Host)
WHERE NOT $only_bad OR r.label = 'Malicious'
RETURN s.ip AS src, t.ip AS dst, r.proto AS proto, r.port AS port, r.label AS label,
       r.attack_type AS attack, r.flows AS flows,
       s.private AS src_private, t.private AS dst_private,
       s.sent_malicious AS src_bad, t.sent_malicious AS dst_bad
ORDER BY r.flows DESC LIMIT $limit"""


@st.cache_data(ttl=TTL, show_spinner="Chargement du graphe…")
def graph_edges(scenario: str, only_bad: bool, limit: int) -> pd.DataFrame:
    with neo4j_driver().session() as s:
        rows = [r.data() for r in s.run(EDGES_CYPHER, scenario=scenario, only_bad=only_bad, limit=int(limit))]
    return pd.DataFrame(rows)


def spring_layout(nodes: list[str], edges: list[tuple[str, str]], seed: int = 7, iters: int = 120) -> dict:
    """Disposition force-dirigée (Fruchterman-Reingold) en numpy, suffisante pour quelques centaines de nœuds."""
    n = len(nodes)
    if n < 2:
        return {v: (0.0, 0.0) for v in nodes}
    idx = {v: i for i, v in enumerate(nodes)}
    pos = np.random.default_rng(seed).uniform(-1, 1, (n, 2))
    E = np.array([(idx[a], idx[b]) for a, b in edges if a != b]) if edges else np.empty((0, 2), int)
    k, t = 1 / np.sqrt(n), 0.15
    for _ in range(iters):
        d = pos[:, None, :] - pos[None, :, :]
        dist = np.linalg.norm(d, axis=-1) + 1e-6
        disp = (d / dist[..., None] * (k * k / dist)[..., None]).sum(axis=1)
        if len(E):
            dv = pos[E[:, 0]] - pos[E[:, 1]]
            dl = np.linalg.norm(dv, axis=1) + 1e-6
            f = dv / dl[:, None] * (dl * dl / k)[:, None]
            np.add.at(disp, E[:, 0], -f)
            np.add.at(disp, E[:, 1], f)
        ln = np.linalg.norm(disp, axis=1) + 1e-6
        pos += disp / ln[:, None] * np.minimum(ln, t)[:, None]
        t *= 0.96
    return {v: (float(pos[i, 0]), float(pos[i, 1])) for v, i in idx.items()}


# ------------------------------------------------------------------ Redis
def _redis_scenarios(r) -> list[str]:
    return sorted({k.split(":")[1] for k in r.scan_iter(match=f"{rc.P}:*:meta", count=1000)})


@st.cache_data(ttl=60, show_spinner=False)
def redis_scenarios() -> list[str]:
    return _redis_scenarios(redis_conn())


@st.cache_data(ttl=60, show_spinner=False)
def redis_meta(scenario: str) -> dict:
    return redis_conn().hgetall(rc.k_meta(scenario))


@st.cache_data(ttl=60, show_spinner="Lecture des compteurs Redis…")
def redis_timeseries(scenario: str, window: int) -> pd.DataFrame:
    rows = rc.timeseries(redis_conn(), scenario, window)
    df = pd.DataFrame(rows)
    if not df.empty:
        df["ts"] = pd.to_datetime(df["bucket"], unit="s", utc=True)
    return df


@st.cache_data(ttl=60, show_spinner=False)
def redis_top(scenario: str, kind: str, n: int = 10) -> pd.DataFrame:
    return pd.DataFrame(rc.top(redis_conn(), scenario, kind, n), columns=["Membre", "Flows"])


@st.cache_data(ttl=60, show_spinner=False)
def redis_alerts(scenario: str, count: int = 5000) -> pd.DataFrame:
    al = pd.DataFrame(rc.get_alerts(redis_conn(), scenario, count))
    if al.empty:
        return al
    al["distinct_dsts"] = al["distinct_dsts"].astype(int)
    al["ts"] = pd.to_datetime(al["bucket"].astype(int), unit="s", utc=True)
    return al


# ------------------------------------------------------------------ agrégats sur les fichiers qualité
def quality_totals(qs: list[dict]) -> dict:
    tot = Counter()
    drops, nulls = Counter(), Counter()
    for q in qs:
        tot["read"] += q.get("rows_read", 0)
        tot["kept"] += q.get("rows_kept", 0)
        tot["dropped"] += q.get("rows_dropped", 0)
        tot["malformed"] += q.get("lines", {}).get("malformed_skipped", 0)
        tot["dup_uid"] += q.get("duplicate_uid_across_chunks", 0)
        tot["seconds"] += q.get("seconds", 0)
        drops.update(q.get("drops", {}))
        nulls.update(q.get("nulls", {}))
    return {**tot, "drops": dict(drops), "nulls": dict(nulls)}
