# IoT-23 Big Data Analytics Platform

Pipeline: raw `conn.log.labeled` -> validation/cleaning -> MongoDB -> Neo4j -> Redis -> dashboard + ML.

## Quick start
```bash
cp .env.example .env      # edit passwords
make up                   # start MongoDB, Neo4j, Redis
make install && source .venv/bin/activate
make test                 # unit tests (no services needed)
make test-all             # + smoke test: services reachable
```
Neo4j browser: http://localhost:7474 (user `neo4j`).

## Layout
| Path | Purpose |
|---|---|
| `src/iot23/ingest` | parsing, cleaning, quality/provenance |
| `src/iot23/mongo` | schema, indexes, loading, aggregations |
| `src/iot23/graph` | Neo4j import and Cypher queries |
| `src/iot23/redis_ts` | counters, sorted sets, Streams replay |
| `src/iot23/ml` | features, Random Forest / XGBoost |
| `dashboard/` | Streamlit app |
| `report/` | quality and performance report |

## Pipeline
`make ingest` -> `make mongo` -> `make graph` -> `make redis` -> `make ml` -> `make dashboard`

### Step 1 - ingest (`make ingest`)
Put each scenario's `conn.log.labeled` under `data/raw/` (any sub-folder depth; the scenario name is taken from the `CTU-...-Capture-N-M` folder). Output in `data/processed/`:
- `flows/<scenario>.csv` (add `--format parquet|both` via `python -m iot23.ingest.parse_conn_log`)
- `quality/<scenario>.json` - SHA-256, drops by reason, nulls, label / protocol counts
- `quality_report.md` - one table for the whole dataset (feeds the report)

### Step 2 - MongoDB (`make mongo`)
Model and indexes: `docs/mongodb_schema.md`. Then:
```bash
make queries                               # list the 10 aggregation queries
make q Q=class_balance
make q Q=top_talkers ARGS="--scenario CTU-IoT-Malware-Capture-1-1 --limit 10"
make bench-mongo                           # with vs without indexes -> data/processed/mongo_benchmark.json
```

### Step 3 - Neo4j (`make graph`, `make graph-gds`)
One `:Host` per (scenario, IP) and one `:FLOWS_TO` edge per (src, dst, proto, port, label, attack type), aggregated by MongoDB (`--source files` aggregates the processed files instead). Per-host statistics are stored on the nodes; `make graph-gds` adds PageRank and Louvain communities.
```bash
python -m iot23.graph.queries list
make gq Q=port_scanners ARGS="--scenario CTU-IoT-Malware-Capture-1-1 --p min_targets=50"
make gq Q=cc_candidates ARGS="--scenario CTU-IoT-Malware-Capture-1-1"
```
Browser: http://localhost:7474, e.g. `MATCH (h:Host {scenario:'CTU-IoT-Malware-Capture-1-1'})-[r:FLOWS_TO]->(t) RETURN h,r,t LIMIT 100`.

### Step 4 - Redis (`make redis`, `make redis-stream`)
Event-time counters (1 min and 1 h buckets), distinct sources (HyperLogLog), top-N rankings and fan-out alerts.
`make redis` is the fast bulk path; `make redis-stream SC=<scenario>` replays through a Stream (consumer group, backpressure, `--speed` x real time). `make redis-report SC=<scenario>` prints the results; `make bench-redis SC=<scenario>` compares Redis and MongoDB counters.

### Step 5 - Machine learning (`make ml-features`, `make ml`, `make ml-all`)
Features never include IPs, scenario or timestamp. Three evaluation splits (time, scenario, random) so you can show how much leakage inflates scores; `data/processed/ml/results/compare.md` lines them up.
```bash
python -m iot23.ml.train --split scenario --models rf,xgb --max-rows-per-scenario 500000
```

### Report
`report/outline.md` maps every section to the file that provides its numbers.

## Team
- Name 1, Name 2, Name 3
