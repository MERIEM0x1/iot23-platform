export PYTHONPATH := src
PY ?= python

.PHONY: up down reset install test test-all ingest mongo mongo-fresh queries q bench-mongo \
        graph graph-fresh graph-gds gq redis redis-stream redis-report bench-redis \
        ml-features ml ml-all dashboard

up:
	docker compose up -d
down:
	docker compose down
reset:
	docker compose down -v
install:
	python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
test:            ## unit tests, no Docker needed (Redis tests use fakeredis if no server is running)
	$(PY) -m pytest -m "not integration"
test-all:        ## also checks the 3 services are reachable (after `make up`)
	$(PY) -m pytest

ingest:          ## raw conn.log.labeled -> data/processed (CSV + quality report)
	$(PY) -m iot23.ingest.parse_conn_log

mongo:           ## load processed flows into MongoDB, then build indexes
	$(PY) -m iot23.mongo.load
mongo-fresh:
	$(PY) -m iot23.mongo.load --drop
queries:
	$(PY) -m iot23.mongo.queries list
q:               ## make q Q=top_talkers ARGS="--scenario X --limit 10"
	$(PY) -m iot23.mongo.queries run $(Q) $(ARGS)
bench-mongo:
	$(PY) -m iot23.mongo.benchmark

graph:           ## build the Neo4j graph (edges aggregated by MongoDB)
	$(PY) -m iot23.graph.load
graph-fresh:
	$(PY) -m iot23.graph.load --drop
graph-gds:       ## PageRank / Louvain / WCC for every scenario in the graph
	$(PY) -m iot23.graph.gds --all
gq:              ## make gq Q=port_scanners ARGS="--scenario X --p min_targets=50"   (list: python -m iot23.graph.queries list)
	$(PY) -m iot23.graph.queries run $(Q) $(ARGS)

redis:           ## bulk-load all scenarios into Redis counters (fast path, no stream)
	$(PY) -m iot23.redis_ts.replay run --all --no-stream
redis-stream:    ## demo: replay one scenario through a Stream at 600x   make redis-stream SC=CTU-IoT-Malware-Capture-1-1
	$(PY) -m iot23.redis_ts.replay run --scenario $(SC) --speed 600 --workers 2
redis-report:
	$(PY) -m iot23.redis_ts.replay report --scenario $(SC)
bench-redis:     ## make bench-redis SC=CTU-IoT-Malware-Capture-1-1
	$(PY) -m iot23.redis_ts.benchmark --scenario $(SC)

ml-features:     ## export the feature table (data/processed/ml/features)
	$(PY) -m iot23.ml.features
ml:              ## train RF + XGBoost with a time split
	$(PY) -m iot23.ml.train
ml-all:          ## time, scenario and random splits -> results/compare.md
	$(PY) -m iot23.ml.train --split time && $(PY) -m iot23.ml.train --split scenario && $(PY) -m iot23.ml.train --split random

dashboard:
	streamlit run dashboard/app.py
