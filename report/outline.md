# Report outline - IoT-23 Big Data Analytics Platform

Target length: 25-30 pages + appendices. Every number in the report must come from a file produced by a
command below (column "Evidence"), so the report can be regenerated and checked.

## 0. Front matter
Title, team (max 3), course (Big Data Analytics, Master 2 GL 2026-2027, C. Salmi), date, repo link, one-paragraph abstract
(problem, pipeline, 3 headline results).

## 1. Introduction and problem statement (Introduction et problematique) - 1-2 p.
- Why IoT flows are hard: volume, heterogeneity, class imbalance, temporal behaviour, relations between hosts.
- Pedagogical question from the brief: a pipeline that is reliable, queryable, extensible, measurable, reusable.
- Contributions (bullets) and what is out of scope.

## 2. Dataset: IoT-23 - 2 p.
- Origin (Stratosphere Lab), the 23 captures (20 malware, 3 benign), why Kaggle CSVs are not used (already preprocessed).
- `conn.log.labeled` fields; the labelling columns; the `tunnel_parents   label   detailed-label` quirk.
- Table: scenario, rows, % malicious, attack types, duration.  **Evidence:** `data/processed/quality_report.md`
- Imbalance finding: single-class scenarios, dominant scenarios, consequences for evaluation.

## 3. Architecture and design choices (Architecture) - 3 p.
- Diagram: raw logs -> parser -> MongoDB -> Neo4j / Redis -> ML + dashboard.
- Polyglot persistence table: why MongoDB (flows), Neo4j (relationships), Redis (hot time windows). What each is bad at.
- Reproducibility: docker-compose, pinned images, Makefile targets, seeds, SHA-256 provenance, tests.  **Evidence:** `docker-compose.yml`, `Makefile`

## 4. Ingestion, cleaning, quality and provenance - 3 p.
- Parser design (streaming chunks, null tokens, typing, label normalisation).
- Table: rows read / kept / dropped by reason, failed casts, negative values, duplicate uids.  **Evidence:** `quality/<scenario>.json`
- Provenance: file hash, row number, parser version, load run id carried into every MongoDB document.
- Unit tests for dirty cases (what each test protects against).
- Throughput (rows/s).  **Evidence:** `rows_per_sec` in the quality files

## 5. MongoDB - 4 p.
- Document model and why (nested src/dst/orig/resp, omitted nulls, `_id = scenario:uid`), validator.  **Evidence:** `docs/mongodb_schema.md`
- Index design table (each index <-> query it serves).
- Aggregation queries: for each of the 10, the question, the result (table or chart), one insight.  **Evidence:** `make q Q=...`
- Benchmarks: (a) query latency with vs without indexes, explain plans (COLLSCAN vs IXSCAN, docs examined);
  (b) ingestion rate with indexes built first / after / none, validator on / off.  **Evidence:** `mongo_benchmark.json`, `mongo_load_metrics.json`
- Discussion: cost of indexes on writes, cold-cache caveat.

## 6. Neo4j graph analysis - 4 p.
- Model: Host unique per (scenario, ip) and why; edge key (src, dst, proto, port, label, attack); host statistics.
- Loading: aggregation in MongoDB, batch UNWIND/MERGE, edges/s, verification counts.  **Evidence:** `graph_load_metrics.json`
- Cypher findings: scanners (fan-out), vertical scans, infected devices, C&C candidates, time-ordered propagation paths.
  One figure per finding (Neo4j Browser screenshot or exported subgraph).  **Evidence:** `python -m iot23.graph.queries run ...`
- GDS: PageRank and Louvain per scenario; do central hosts / communities line up with malicious senders?
- Limits: parallel edges, aggregation hides per-flow timing, graph size for scanning scenarios.

## 7. Redis: temporal processing - 3 p.
- Key design (event-time buckets, HLL for distinct sources, ZSET top-N, alert stream).
- Streams replay: producer pacing (speed factor), consumer group, backpressure, at-least-once semantics and its consequence.
- Fan-out alerting: threshold, TTL, alert-once; precision/latency of alerts versus labelled scans.
- Benchmarks: stream vs direct path, Redis vs MongoDB counters (write rate, read latency), memory.  **Evidence:** `redis_replay_metrics.json`, `redis_benchmark.json`
- Limits: approximate HLL, top-N trimming, wall-clock TTL vs event time.

## 8. Machine learning - 4 p.
- Feature design table (groups, meaning, why); what is excluded and why (IPs, scenario, timestamp).  **Evidence:** `ml/features/feature_dictionary.json`
- Evaluation protocol: time split (with purge gap), scenario split, random split as a deliberately optimistic baseline.
- Imbalance handling (class weights, scale_pos_weight); test set never resampled.
- Results table: Random Forest vs XGBoost vs dummy x 3 splits (precision, recall, F1, PR-AUC, FPR).  **Evidence:** `ml/results/compare.md`
- Key figure: F1 drop from random -> time -> scenario split = how much leakage inflates scores.
- Error analysis: recall per attack type and per scenario, confusion matrices, top feature importances, with/without context features.  **Evidence:** `by_attack_*.csv`, `by_scenario_*.csv`, `importance_*.csv`
- Cost: fit time, inference ms per 1000 rows.

## 9. Dashboard - 1-2 p.
Views and the data store behind each (Mongo: class balance / top talkers; Neo4j: ego graph; Redis: live windows and alerts; ML: metrics). Screenshots.

## 10. Performance and quality summary - 1-2 p.
One consolidated table: stage, metric, value, setup (machine, data size). Tests: number, what they cover, how to run.

## 11. Limitations and future work - 1 p.
Offline context features vs real-time, labels are heuristic (Zeek + capture-level labelling), duplicate handling across chunks,
at-least-once delivery, single-node databases, no concept-drift evaluation, multi-class attack-type classification.

## 12. Conclusion - 0.5 p.

## Appendices
A. Repository structure and run instructions (`README.md`)  B. MongoDB schema and index list  C. Cypher queries  D. Feature dictionary
E. Full per-scenario quality table  F. Team contribution table (who did what)

## Brief-to-section checklist
| Requirement in the brief | Section |
|---|---|
| Ingestion, cleaning, quality and provenance checks | 4 |
| MongoDB modelling and queries | 5 |
| Neo4j communication graphs | 6 |
| Redis counters, optional Streams replay | 7 |
| Tests, benchmarks, dashboard, documentation | 5-10, App. A |
| Random Forest / XGBoost | 8 |
| No Kaggle CSVs | 2, 4 |
| End-to-end reproducible solution | 3, App. A |

## Before writing: facts to verify on the real data
- [ ] Number of scenarios and rows actually processed; which scenarios are single-class.
- [ ] Attack-type names present vs the canonical list in `parse_conn_log.py` (`KNOWN_ATTACKS`).
- [ ] Cypher queries and GDS calls ran without errors on your Neo4j version.
- [ ] MongoDB validator accepted all documents (`errors=0` in the loader output).
- [ ] Benchmarks run on an otherwise idle machine; write down CPU, RAM, disk, Docker limits.
- [ ] Compare ML splits on the same data and seed.
