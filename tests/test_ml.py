import json

import numpy as np
import pandas as pd
import pytest

from iot23.ml import features as F
from iot23.ml import train as T


def synth_flows(scenario: str, n: int = 2400, seed: int = 0, mal_frac: float = 0.4, t0: float = 1_545_000_000.0) -> pd.DataFrame:
    """Processed-schema flows: scans (S0, tiny, many targets) vs. normal traffic (SF, dns/http)."""
    rng = np.random.default_rng(seed)
    mal = rng.random(n) < mal_frac
    ts = np.sort(t0 + rng.uniform(0, 3600, n))
    state = np.where(mal, rng.choice(["S0", "S0", "REJ"], n), rng.choice(["SF", "SF", "S1"], n))
    df = pd.DataFrame({
        "scenario": scenario, "ts": ts,
        "orig_h": np.where(mal, "192.168.1.50", [f"192.168.1.{i}" for i in rng.integers(2, 20, n)]),
        "orig_p": rng.integers(1024, 65535, n),
        "resp_h": [f"{rng.integers(1, 200)}.{rng.integers(0, 255)}.1.1" if m else "8.8.8.8" for m in mal],
        "resp_p": np.where(mal, rng.choice([23, 2323, 80], n), rng.choice([53, 443, 80], n)),
        "proto": np.where(mal, "tcp", rng.choice(["tcp", "udp"], n)),
        "service": np.where(mal, None, rng.choice(["dns", "ssl", "http"], n)),
        "duration": np.where(mal, np.nan, rng.exponential(2.0, n)),
        "orig_bytes": np.where(mal, 0, rng.integers(40, 5000, n)),
        "resp_bytes": np.where(mal, 0, rng.integers(40, 20000, n)),
        "conn_state": state, "missed_bytes": 0,
        "history": np.where(mal, "S", rng.choice(["ShADadFf", "ShADad"], n)),
        "orig_pkts": np.where(mal, 1, rng.integers(3, 30, n)),
        "orig_ip_bytes": np.where(mal, 60, rng.integers(200, 6000, n)),
        "resp_pkts": np.where(mal, 0, rng.integers(3, 30, n)),
        "resp_ip_bytes": np.where(mal, 0, rng.integers(200, 25000, n)),
        "label": np.where(mal, "Malicious", "Benign"),
        "detailed_label": np.where(mal, rng.choice(["PartOfAHorizontalPortScan", "C&C"], n), None),
        "is_malicious": mal.astype("int8"),
    })
    for c in ["orig_p", "resp_p", "orig_bytes", "resp_bytes", "missed_bytes", "orig_pkts", "orig_ip_bytes",
              "resp_pkts", "resp_ip_bytes"]:
        df[c] = df[c].astype("Int64")
    return df


@pytest.fixture
def processed(tmp_path):
    """data/processed-like folder with 4 scenarios (one benign-only)."""
    (tmp_path / "flows").mkdir()
    for i, (sc, frac) in enumerate([("CTU-IoT-Malware-Capture-1-1", 0.4), ("CTU-IoT-Malware-Capture-2-1", 0.5),
                                    ("CTU-IoT-Malware-Capture-3-1", 0.3), ("CTU-IoT-Malware-Capture-4-1", 0.0)]):
        synth_flows(sc, seed=i, mal_frac=frac, t0=1_545_000_000 + i * 10_000).to_parquet(tmp_path / "flows" / f"{sc}.parquet", index=False)
    return tmp_path


def test_feature_columns_and_no_identifier_leakage():
    assert len(F.FEATURE_COLUMNS) == len(set(F.FEATURE_COLUMNS))
    forbidden = {"ts", "scenario", "uid", "src_ip", "dst_ip", "orig_h", "resp_h", "label", "attack_type", "y", "row_no"}
    assert not forbidden & set(F.FEATURE_COLUMNS)
    assert not set(F.META_COLUMNS) & set(F.FEATURE_COLUMNS)
    assert set(F.FEATURE_COLUMNS) == set(F.feature_dictionary()["features"])


def test_build_features_values():
    df = synth_flows("S", n=300, seed=1)
    out = F.build_features(df)
    assert list(out.columns) == F.META_COLUMNS + F.FEATURE_COLUMNS and len(out) == 300
    assert out[F.FEATURE_COLUMNS].dtypes.eq("float32").all()
    proto = out[["proto_tcp", "proto_udp", "proto_icmp", "proto_other"]].sum(axis=1)
    assert (proto == 1).all()                                              # exactly one protocol each
    assert (out[F.STATE_COLUMNS].sum(axis=1) == 1).all()
    assert (out[F.SERVICE_COLUMNS].sum(axis=1) == 1).all()
    scan = out[out.y == 1].iloc[0]
    assert scan["hist_S"] == 1 and scan["hist_len"] == 1 and scan["src_private"] == 1 and scan["dst_private"] == 0
    assert np.isnan(scan["bytes_per_sec"]) and scan["bytes_ratio"] == 1.0 and scan["dst_port_class"] in (0, 1)
    benign = out[out.y == 0].iloc[0]
    assert benign["hist_h"] >= 1 and benign["hist_A"] >= 1 and benign["bytes_per_sec"] > 0


def test_context_features_hand_checked():
    base = dict(scenario="S", orig_p=1000, proto="tcp", service=None, duration=1.0, orig_bytes=1, resp_bytes=1,
                missed_bytes=0, history="S", orig_pkts=1, orig_ip_bytes=1, resp_pkts=0, resp_ip_bytes=0,
                label="Benign", detailed_label=None, is_malicious=0)
    rows = [  # src A: 3 flows in minute 0 to 2 hosts / 2 ports (one S0); src B alone; src A again in minute 1
        dict(base, ts=0.0, orig_h="A", resp_h="X", resp_p=80, conn_state="S0"),
        dict(base, ts=10.0, orig_h="A", resp_h="X", resp_p=81, conn_state="SF"),
        dict(base, ts=20.0, orig_h="A", resp_h="Y", resp_p=80, conn_state="SF"),
        dict(base, ts=30.0, orig_h="B", resp_h="X", resp_p=80, conn_state="SF"),
        dict(base, ts=70.0, orig_h="A", resp_h="X", resp_p=80, conn_state="SF")]
    df = pd.DataFrame(rows)
    for c in ["orig_p", "resp_p", "orig_bytes", "resp_bytes", "missed_bytes", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes"]:
        df[c] = df[c].astype("Int64")
    out = F.build_features(df, window=60)
    first = out.iloc[0]
    assert first["ctx_src_flows"] == 3 and first["ctx_src_dst_hosts"] == 2 and first["ctx_src_dst_ports"] == 2
    assert first["ctx_src_s0_frac"] == pytest.approx(1 / 3)
    assert first["ctx_dst_flows"] == 3 and first["ctx_dst_src_hosts"] == 2     # X hit by A (x2) and B in minute 0
    assert out.iloc[3]["ctx_src_flows"] == 1                                   # B alone
    assert out.iloc[4]["ctx_src_flows"] == 1                                   # A in minute 1
    nc = F.build_features(df, context=False)
    assert nc[F.CONTEXT_COLUMNS].isna().all().all()


def test_time_split_has_no_overlap():
    dfs = [F.build_features(synth_flows(f"S{i}", n=800, seed=i, t0=1e9 + i * 1e5)) for i in range(3)]
    df = pd.concat(dfs, ignore_index=True)
    train, test = T.split_time(df, 0.3, purge_s=120)
    assert len(train) and len(test) and abs(len(test) / len(df) - 0.3) < 0.05
    for sc, g in df.groupby("scenario"):
        tr, te = train[train.scenario == sc], test[test.scenario == sc]
        assert tr.ts.max() < te.ts.min() - 100                                 # purge gap respected


def test_scenario_split_is_disjoint_with_both_classes():
    df = pd.concat([F.build_features(synth_flows(f"S{i}", n=500, seed=i, mal_frac=f))
                    for i, f in enumerate([0.4, 0.5, 0.0, 0.3, 0.6])], ignore_index=True)
    train, test, held = T.split_scenario(df, 0.3, seed=1)
    assert not set(train.scenario) & set(test.scenario) and set(test.scenario) == set(held)
    assert train.y.nunique() == 2 and test.y.nunique() == 2
    assert held == T.split_scenario(df, 0.3, seed=1)[2]                        # deterministic
    with pytest.raises(ValueError, match="single class"):
        T.split_scenario(df, test_scenarios=["S2"])                            # benign-only test side


def test_evaluate_known_values():
    y = np.array([0, 0, 0, 0, 1, 1, 1, 1])
    p = np.array([0.1, 0.2, 0.6, 0.3, 0.9, 0.8, 0.4, 0.7])
    m = T.evaluate(y, p, 0.5)
    assert m["confusion"] == {"tn": 3, "fp": 1, "fn": 1, "tp": 3}
    assert m["precision"] == 0.75 and m["recall"] == 0.75 and m["false_positive_rate"] == 0.25
    assert m["support"] == {"rows": 8, "malicious": 4, "malicious_share": 0.5}
    assert T.evaluate(np.zeros(4, int), np.zeros(4))["roc_auc"] is None


def test_end_to_end_train_time_and_scenario(processed):
    base = ["--input", str(processed), "--models", "rf,xgb", "--trees", "30", "--n-jobs", "2"]
    out = T.run(_args(base + ["--split", "time"]))
    assert (processed / "ml" / "features" / "feature_dictionary.json").exists()   # features built on demand
    for name in ("rf", "xgb"):
        assert out["models"][name]["f1"] > 0.95 and out["models"][name]["recall"] > 0.95
    assert out["models"]["dummy"]["f1"] < out["models"]["rf"]["f1"]
    res = processed / "ml" / "results" / "time"
    for f in ["metrics.json", "metrics.md", "confusion_rf.csv", "importance_xgb.csv", "by_scenario_rf.csv", "by_attack_rf.csv"]:
        assert (res / f).exists(), f
    imp = pd.read_csv(res / "importance_rf.csv")
    assert set(imp.feature) == set(F.FEATURE_COLUMNS) and imp.importance.sum() == pytest.approx(1.0, abs=1e-6)
    assert (processed / "ml" / "models" / "time" / "xgb.json").exists()
    by_atk = pd.read_csv(res / "by_attack_rf.csv")
    assert set(by_atk.attack_type) <= {"PartOfAHorizontalPortScan", "C&C"}

    out2 = T.run(_args(base + ["--split", "scenario", "--no-context", "--models", "rf"]))
    assert out2["config"]["held_out_scenarios"] and "ctx_src_flows" not in out2["config"]["features"]
    cmp = (processed / "ml" / "results" / "compare.md").read_text()
    assert "time" in cmp and "scenario" in cmp


def test_random_split_warns(processed, capsys):
    T.run(_args(["--input", str(processed), "--split", "random", "--models", "rf", "--trees", "10"]))
    assert "WARNING" in capsys.readouterr().out


def test_feature_cli_csv(processed):
    assert F.main(["--input", str(processed), "--format", "csv", "--scenario", "Capture-1-1"]) == 0
    csv = processed / "ml" / "features" / "CTU-IoT-Malware-Capture-1-1.csv"
    d = pd.read_csv(csv)
    assert list(d.columns) == F.META_COLUMNS + F.FEATURE_COLUMNS
    assert json.loads((processed / "ml" / "features" / "features_summary.json").read_text())[0]["rows"] == len(d)


def _args(argv):
    return T.parse_args(argv)
