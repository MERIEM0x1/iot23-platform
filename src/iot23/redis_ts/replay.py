"""Replay a capture through a Redis Stream and aggregate it with a consumer group.

    producer --XADD--> iot23:<sc>:stream --XREADGROUP--> worker 1..N --> counters / rankings / alerts

Usage::

    python -m iot23.redis_ts.replay run --scenario CTU-IoT-Malware-Capture-1-1            # as fast as possible
    python -m iot23.redis_ts.replay run --scenario ... --speed 600 --workers 2             # 600x real time
    python -m iot23.redis_ts.replay run --all --no-stream                                  # bulk load, fast path
    python -m iot23.redis_ts.replay run --all --source mongo
    python -m iot23.redis_ts.replay report --scenario ...
    python -m iot23.redis_ts.replay reset --scenario ...

Design notes
- Pacing uses *event time*: with ``--speed S`` one second of capture takes 1/S seconds (0 = no pacing).
- Backpressure: the producer waits while (undelivered + pending) entries exceed ``--high-water``,
  so a slow consumer never loses data to stream trimming.
- Delivery is at-least-once: a worker that crashes after processing but before XACK causes a
  redelivery (and a double count) of at most one batch. Entries left pending are re-processed
  first when a worker with the same name restarts.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from pathlib import Path

import redis

from iot23 import config
from iot23.flows_io import iter_events, list_flow_files
from iot23.redis_ts import counters
from iot23.redis_ts.counters import Config, connect, k_alerts, k_stream

GROUP = "iot23-workers"
_STR_FIELDS = ["uid", "src", "dst", "proto", "conn_state", "label", "attack"]


def event_to_fields(ev: dict) -> dict[str, str]:
    f = {"ts": repr(float(ev["ts"])), "ob": str(ev.get("ob") or 0), "rb": str(ev.get("rb") or 0),
         "dur": str(ev.get("dur") or 0.0), "port": "" if ev.get("port") is None else str(ev["port"])}
    for k in _STR_FIELDS:
        f[k] = ev.get(k) or ""
    return f


def fields_to_event(scenario: str, f: dict) -> dict:
    return {"scenario": scenario, "uid": f["uid"], "ts": float(f["ts"]), "src": f["src"], "dst": f["dst"],
            "port": int(f["port"]) if f.get("port") else None, "proto": f.get("proto") or None,
            "conn_state": f.get("conn_state") or None, "label": f.get("label") or None,
            "attack": f.get("attack") or None, "ob": int(f["ob"]), "rb": int(f["rb"]), "dur": float(f["dur"])}


def ensure_group(r: redis.Redis, scenario: str, group: str = GROUP) -> None:
    try:
        r.xgroup_create(k_stream(scenario), group, id="0", mkstream=True)
    except redis.ResponseError as e:
        if "BUSYGROUP" not in str(e):
            raise


def backlog(r: redis.Redis, scenario: str, group: str = GROUP) -> int:
    """Entries not yet delivered + delivered but not acknowledged."""
    try:
        groups = r.xinfo_groups(k_stream(scenario))
    except redis.ResponseError:   # stream does not exist yet (standalone `produce` before any consumer)
        return 0
    for g in groups:
        if g["name"] == group:
            lag = g.get("lag")
            if lag is None:  # lag unknown after trimming: fall back to the whole stream
                return r.xlen(k_stream(scenario))
            return int(lag) + int(g["pending"])
    return 0


def produce(r: redis.Redis, events, scenario: str, speed: float = 0.0, maxlen: int = 1_000_000,
            batch: int = 1000, high_water: int | None = 100_000, group: str = GROUP,
            stop: threading.Event | None = None) -> int:
    """XADD events in order. high_water=None disables backpressure."""
    stream, n, buf = k_stream(scenario), 0, []
    t0_wall, ts0 = time.perf_counter(), None

    def flush():
        nonlocal buf, n
        if not buf:
            return
        if speed > 0:
            target = t0_wall + (buf[0]["ts"] - ts0) / speed
            delay = target - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
        while high_water and backlog(r, scenario, group) > high_water:
            if stop is not None and stop.is_set():
                return
            time.sleep(0.02)
        pipe = r.pipeline(transaction=False)
        for ev in buf:
            pipe.xadd(stream, event_to_fields(ev), maxlen=maxlen or None, approximate=bool(maxlen))
        pipe.execute()
        n += len(buf)
        buf = []

    for ev in events:
        if ts0 is None:
            ts0 = ev["ts"]
        buf.append(ev)
        if len(buf) >= batch:
            flush()
    flush()
    return n


def consume(r: redis.Redis, scenario: str, consumer: str, cfg: Config, group: str = GROUP, batch: int = 1000,
            block_ms: int = 500, producer_done: threading.Event | None = None,
            idle_exit_s: float | None = None) -> dict:
    """Read the group until the producer is done and the backlog is empty (or idle for idle_exit_s)."""
    stream = k_stream(scenario)
    ensure_group(r, scenario, group)
    done = alerts = 0
    last_data = time.monotonic()
    pending_first = True  # re-process entries delivered to this consumer name but never acknowledged
    while True:
        start_id = "0" if pending_first else ">"
        resp = r.xreadgroup(group, consumer, {stream: start_id}, count=batch,
                            block=None if pending_first else block_ms)
        entries = resp[0][1] if resp else []
        if pending_first and not entries:
            pending_first = False
            continue
        if not entries:
            if producer_done is not None and producer_done.is_set() and backlog(r, scenario, group) == 0:
                break
            if idle_exit_s is not None and time.monotonic() - last_data > idle_exit_s:
                break
            continue
        last_data = time.monotonic()
        events = [fields_to_event(scenario, f) for _, f in entries if f]   # f is None if the entry was trimmed
        res = counters.process_batch(r, events, cfg)
        r.xack(stream, group, *[i for i, _ in entries])
        done += res["events"]
        alerts += len(res["alerts"])
    return {"consumer": consumer, "events": done, "alerts": alerts}


def run(r: redis.Redis, events, scenario: str, cfg: Config, speed: float = 0.0, workers: int = 1,
        batch: int = 1000, high_water: int = 100_000, maxlen: int = 1_000_000) -> dict:
    """Producer thread + N consumer threads; returns throughput figures."""
    ensure_group(r, scenario)
    producer_done, stop = threading.Event(), threading.Event()
    errors: list[BaseException] = []
    out = {"produced": 0, "consumers": []}
    lock = threading.Lock()

    def prod():
        try:
            out["produced"] = produce(r, events, scenario, speed, maxlen, batch, high_water, stop=stop)
        except BaseException as e:  # noqa: BLE001 - re-raised in the main thread
            errors.append(e)
            stop.set()
        finally:
            producer_done.set()

    def work(name):
        try:
            res = consume(r, scenario, name, cfg, batch=batch, producer_done=producer_done)
            with lock:
                out["consumers"].append(res)
        except BaseException as e:  # noqa: BLE001
            errors.append(e)
            stop.set()

    t0 = time.perf_counter()
    threads = [threading.Thread(target=prod, name="producer")] + \
              [threading.Thread(target=work, args=(f"w{i + 1}",), name=f"w{i + 1}") for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        raise errors[0]
    secs = time.perf_counter() - t0
    processed = sum(c["events"] for c in out["consumers"])
    return {"scenario": scenario, "produced": out["produced"], "processed": processed, "workers": workers,
            "alerts": sum(c["alerts"] for c in out["consumers"]), "seconds": round(secs, 2),
            "events_per_sec": round(processed / secs) if secs else 0, "speed": speed,
            "window": cfg.windows, "consumers": out["consumers"]}


def run_direct(r: redis.Redis, events, scenario: str, cfg: Config, batch: int = 1000) -> dict:
    """Fast path: same counters, no stream (about 7x faster; use for bulk loading the whole dataset)."""
    t0 = time.perf_counter()
    n = alerts = 0
    buf = []
    for ev in events:
        buf.append(ev)
        if len(buf) >= batch:
            res = counters.process_batch(r, buf, cfg)
            n, alerts, buf = n + res["events"], alerts + len(res["alerts"]), []
    if buf:
        res = counters.process_batch(r, buf, cfg)
        n, alerts = n + res["events"], alerts + len(res["alerts"])
    secs = time.perf_counter() - t0
    return {"scenario": scenario, "produced": n, "processed": n, "workers": 0, "alerts": alerts,
            "seconds": round(secs, 2), "events_per_sec": round(n / secs) if secs else 0, "speed": 0,
            "window": cfg.windows, "consumers": []}


def report(r: redis.Redis, scenario: str, window: int = 60) -> str:
    meta = r.hgetall(counters.k_meta(scenario))
    ts = counters.timeseries(r, scenario, window)
    lines = [f"Scenario {scenario}: {meta.get('events', 0)} events, {len(ts)} buckets of {window}s"]
    if ts:
        busiest = max(ts, key=lambda x: x["flows"])
        lines.append(f"busiest bucket: {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(busiest['bucket']))} UTC "
                     f"-> {busiest['flows']} flows, {busiest['malicious']} malicious, "
                     f"{busiest.get('distinct_src', '?')} distinct sources")
    for kind in ("src", "dst", "attackers", "malports"):
        lines.append(f"top {kind}: " + ", ".join(f"{m} ({s})" for m, s in counters.top(r, scenario, kind, 5)))
    al = counters.get_alerts(r, scenario, 5)
    n_al = r.xlen(k_alerts(scenario))
    lines.append(f"fan-out alerts: {n_al}" + "".join(
        f"\n  {a['src']} -> {a['distinct_dsts']} distinct hosts in {a['window']}s window starting "
        f"{time.strftime('%H:%M:%S', time.gmtime(int(a['bucket'])))} UTC" for a in al))
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, scen=True):
        if scen:
            g = p.add_mutually_exclusive_group(required=True)
            g.add_argument("--scenario")
            if p.prog.endswith("run"):
                g.add_argument("--all", action="store_true")
        p.add_argument("--window", type=int, default=60, help="primary window (seconds)")

    r_ = sub.add_parser("run", help="producer + consumer group")
    common(r_)
    r_.add_argument("--source", choices=["files", "mongo"], default="files")
    r_.add_argument("--input", type=Path, default=config.PROCESSED_DIR)
    r_.add_argument("--speed", type=float, default=0.0, help="x real time (0 = as fast as possible)")
    r_.add_argument("--workers", type=int, default=2)
    r_.add_argument("--limit", type=int, help="only the first N flows")
    r_.add_argument("--batch", type=int, default=1000)
    r_.add_argument("--high-water", type=int, default=100_000)
    r_.add_argument("--fan-threshold", type=int, default=50)
    r_.add_argument("--ttl", type=int, default=0, help="expire counters after N seconds (0 = keep)")
    r_.add_argument("--no-stream", action="store_true", help="fast path: update counters directly, no Redis Stream")
    r_.add_argument("--keep", action="store_true", help="do not reset the scenario's keys first")
    rep = sub.add_parser("report")
    common(rep)
    rs = sub.add_parser("reset")
    common(rs)
    a = ap.parse_args(argv)

    r = connect()
    r.ping()
    if a.cmd == "report":
        print(report(r, a.scenario, a.window))
        return 0
    if a.cmd == "reset":
        print(f"deleted {counters.reset(r, a.scenario)} keys")
        return 0

    db = None
    if a.source == "mongo":
        from pymongo import MongoClient
        db = MongoClient(config.MONGO_URI)[config.MONGO_DB]
    names = [f.stem for f in list_flow_files(a.input)] if a.all else [a.scenario]
    cfg = Config(windows=(a.window, 3600), fan_threshold=a.fan_threshold, ttl=a.ttl)
    results = []
    for sc in names:
        if not a.keep:
            counters.reset(r, sc)
        print(f"replaying {sc} ({a.source}, speed={a.speed or 'max'}, workers={a.workers}) ...", flush=True)
        events = iter_events(a.source, sc, a.limit, a.input, db)
        if a.no_stream:
            res = run_direct(r, events, sc, cfg, a.batch)
        else:
            res = run(r, events, sc, cfg, a.speed, a.workers, a.batch, a.high_water)
        print(f"  {res['processed']:,} events in {res['seconds']}s = {res['events_per_sec']:,} events/s, "
              f"{res['alerts']} alerts")
        print(report(r, sc, a.window))
        results.append(res)
    (a.input / "redis_replay_metrics.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return 0 if all(x["produced"] == x["processed"] for x in results) else 2


if __name__ == "__main__":
    sys.exit(main())
