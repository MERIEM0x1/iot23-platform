"""Redis counters + Streams replay. Uses a real Redis when reachable (db 15), else fakeredis."""
import threading
import time

import pytest
import redis

from iot23 import config
from iot23.redis_ts import counters, replay
from iot23.redis_ts.counters import Config

SC = "CTU-Test-Capture-1-1"


@pytest.fixture
def r(monkeypatch):
    monkeypatch.setattr(config, "REDIS_DB", 15)
    try:
        c = counters.connect(socket_connect_timeout=0.5)
        c.ping()
    except redis.exceptions.RedisError:
        fakeredis = pytest.importorskip("fakeredis")
        c = fakeredis.FakeRedis(decode_responses=True)
    c.flushdb()
    yield c
    c.flushdb()


def ev(ts, src="10.0.0.1", dst="8.8.8.8", port=23, label="Malicious", attack="C&C", proto="tcp", sc=SC, ob=10, rb=5):
    return {"scenario": sc, "uid": f"u{ts}{src}{dst}", "ts": float(ts), "src": src, "dst": dst, "port": port,
            "proto": proto, "conn_state": "S0", "label": label, "attack": attack if label == "Malicious" else None,
            "ob": ob, "rb": rb, "dur": 1.0}


def test_counters_timeseries_and_rankings(r):
    cfg = Config(windows=(60, 3600), detect=False)
    events = [ev(0, "10.0.0.1"), ev(10, "10.0.0.1"), ev(20, "10.0.0.2", label="Benign", port=443),
              ev(65, "10.0.0.1", proto="udp", port=53), ev(130, "10.0.0.3", label="Benign", port=80)]
    counters.process_batch(r, events[:2], cfg)       # split in two batches: buckets must accumulate
    counters.process_batch(r, events[2:], cfg)
    ts = counters.timeseries(r, SC, 60)
    assert [t["bucket"] for t in ts] == [0, 60, 120]
    assert ts[0]["flows"] == 3 and ts[0]["malicious"] == 2 and ts[0]["benign"] == 1
    assert ts[0]["bytes"] == 45 and ts[0]["distinct_src"] == 2
    assert ts[0]["attacks"] == {"C&C": 2} and ts[1]["protos"] == {"udp": 1}
    hour = counters.timeseries(r, SC, 3600)
    assert len(hour) == 1 and hour[0]["flows"] == 5 and hour[0]["distinct_src"] == 3
    assert counters.top(r, SC, "src", 2)[0] == ("10.0.0.1", 3)
    assert counters.top(r, SC, "attackers", 5) == [("10.0.0.1", 3)]
    assert dict(counters.top(r, SC, "malports", 5)) == {"tcp/23": 2, "udp/53": 1}
    assert counters.timeseries(r, SC, 60, start=60, end=60)[0]["flows"] == 1
    assert r.hget(counters.k_meta(SC), "events") == "5"


def test_fanout_alert_raised_once(r):
    cfg = Config(windows=(60,), fan_threshold=50)
    scan = [ev(i, "10.9.9.9", dst=f"1.1.{i // 250}.{i % 250}") for i in range(60)]
    quiet = [ev(i, "10.0.0.5", dst="8.8.8.8") for i in range(60)]
    a1 = counters.process_batch(r, scan[:30] + quiet, cfg)["alerts"]
    assert a1 == []                                           # only 30 distinct destinations so far
    a2 = counters.process_batch(r, scan[30:], cfg)["alerts"]
    assert len(a2) == 1 and a2[0]["src"] == "10.9.9.9" and a2[0]["distinct_dsts"] == 60
    a3 = counters.process_batch(r, scan, cfg)["alerts"]       # same window again: flag already set
    assert a3 == []
    stored = counters.get_alerts(r, SC)
    assert len(stored) == 1 and stored[0]["src"] == "10.9.9.9" and stored[0]["bucket"] == "0"
    assert r.ttl(counters.k_fan(SC, 60, 0, "10.9.9.9")) > 0   # detection state is transient


def test_top_ranking_is_trimmed(r):
    cfg = Config(windows=(60,), detect=False, top_n=5)
    counters.process_batch(r, [ev(i, dst=f"2.2.2.{i}") for i in range(12)] +
                              [ev(100 + i, dst="2.2.2.0") for i in range(5)], cfg)
    assert r.zcard(counters.k_top(SC, "dst")) == 5
    assert counters.top(r, SC, "dst", 1)[0][0] == "2.2.2.0"   # the heavy hitter survives trimming


def test_ttl_applied_to_counters(r):
    counters.process_batch(r, [ev(0)], Config(windows=(60,), ttl=500, detect=False))
    assert 0 < r.ttl(counters.k_cnt(SC, 60, 0)) <= 500


def test_event_serialisation_roundtrip():
    e = ev(12.5, port=None, label="Benign")
    e["conn_state"] = None
    back = replay.fields_to_event(SC, replay.event_to_fields(e))
    assert back == {**e, "port": None, "conn_state": None, "attack": None}
    assert all(isinstance(v, str) for v in replay.event_to_fields(e).values())


def _events(n, sc=SC):
    out = []
    for i in range(n):
        out.append(ev(i * 0.05, f"10.0.{i % 7}.1", dst=f"9.9.{i % 40}.{i % 200}", sc=sc,
                      label="Malicious" if i % 3 == 0 else "Benign", attack="Okiru", port=20 + i % 5))
    return out


def test_stream_replay_equals_direct_processing(r):
    cfg = Config(windows=(60,), fan_threshold=10 ** 9)
    evs = _events(5000)
    res = replay.run(r, iter(evs), SC, cfg, workers=3, batch=250)
    assert res["produced"] == res["processed"] == 5000
    assert sum(c["events"] for c in res["consumers"]) == 5000
    assert replay.backlog(r, SC) == 0 and r.xinfo_groups(counters.k_stream(SC))[0]["pending"] == 0
    via_stream = counters.timeseries(r, SC, 60)
    direct_sc = SC + "-direct"
    counters.process_batch(r, [dict(e, scenario=direct_sc) for e in evs], cfg)
    assert via_stream == counters.timeseries(r, direct_sc, 60)
    assert counters.top(r, SC, "src", 7) == counters.top(r, direct_sc, "src", 7)


def test_backpressure_bounds_the_backlog(r):
    cfg = Config(windows=(60,), detect=False)
    high, batch = 300, 100
    seen, stop = [0], threading.Event()

    def sample():
        while not stop.is_set():
            try:
                seen[0] = max(seen[0], replay.backlog(r, SC))
            except redis.exceptions.RedisError:
                pass
            time.sleep(0.001)

    t = threading.Thread(target=sample)
    t.start()
    res = replay.run(r, iter(_events(4000)), SC, cfg, workers=1, batch=batch, high_water=high)
    stop.set()
    t.join()
    assert res["processed"] == 4000
    assert seen[0] <= high + batch


def test_speed_paces_in_event_time(r):
    evs = [ev(t, dst=f"3.3.3.{t}") for t in range(0, 11)]      # 10 s of capture
    t0 = time.perf_counter()
    replay.produce(r, iter(evs), SC, speed=20.0, batch=1)       # -> ~0.5 s
    dt = time.perf_counter() - t0
    assert 0.4 <= dt < 2.5 and r.xlen(counters.k_stream(SC)) == 11


def test_unacknowledged_entries_are_recovered(r):
    cfg = Config(windows=(60,), detect=False)
    replay.ensure_group(r, SC)
    replay.produce(r, iter(_events(10)), SC, high_water=None)
    got = r.xreadgroup(replay.GROUP, "w1", {counters.k_stream(SC): ">"}, count=10)   # delivered, never acked
    assert len(got[0][1]) == 10 and r.xinfo_groups(counters.k_stream(SC))[0]["pending"] == 10
    res = replay.consume(r, SC, "w1", cfg, idle_exit_s=0.3, block_ms=50)
    assert res["events"] == 10 and r.xinfo_groups(counters.k_stream(SC))[0]["pending"] == 0
    assert r.hget(counters.k_meta(SC), "events") == "10"


def test_reset_only_touches_one_scenario(r):
    cfg = Config(windows=(60,), detect=False)
    counters.process_batch(r, [ev(0, sc=SC), ev(0, sc=SC + "0")], cfg)
    assert counters.reset(r, SC) > 0
    assert r.keys(f"iot23:{SC}:*") == [] and r.keys(f"iot23:{SC}0:*") != []


def test_report_text(r):
    counters.process_batch(r, [ev(0), ev(1, src="10.0.0.2", label="Benign")], Config(windows=(60,), detect=False))
    txt = replay.report(r, SC)
    assert "2 events" in txt and "top src" in txt


def test_direct_mode_matches_stream_mode(r):
    cfg = Config(windows=(60,), fan_threshold=10 ** 9)
    evs = _events(1500)
    res = replay.run_direct(r, iter(evs), SC, cfg, batch=200)
    assert res["processed"] == 1500
    replay.run(r, iter([dict(e, scenario=SC + "-s") for e in evs]), SC + "-s", cfg, workers=2, batch=200)
    assert counters.timeseries(r, SC, 60) == counters.timeseries(r, SC + "-s", 60)
