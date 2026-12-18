"""Train and evaluate Random Forest / XGBoost flow classifiers (benign vs malicious).

Usage::

    python -m iot23.ml.train                              # time split, RF + XGBoost
    python -m iot23.ml.train --split scenario             # hold out whole captures: generalisation to unseen malware
    python -m iot23.ml.train --split random               # NOT realistic - shows how much leakage inflates scores
    python -m iot23.ml.train --models rf --trees 100 --max-rows-per-scenario 200000 --no-context

Splits (the part that makes results trustworthy)
- time      per scenario: the first (1-test_frac) of the capture trains, the last test_frac tests, with a
            purge gap so the 60 s context windows of train and test never overlap.
- scenario  whole captures are held out (random but seeded, both classes guaranteed on both sides).
- random    row-level shuffle. Neighbouring flows of the same scan land on both sides: optimistic, baseline only.

Imbalance: RF uses class_weight=balanced_subsample, XGBoost uses scale_pos_weight=neg/pos computed on the
train set. The test set is never resampled, so precision reflects the real class ratio.
Outputs: data/processed/ml/results/<run>/ (metrics.json/md, confusion, importances, per-scenario and
per-attack tables) and data/processed/ml/models/<run>/. results/compare.md lines the runs up.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (average_precision_score, balanced_accuracy_score, confusion_matrix,
                             f1_score, matthews_corrcoef, precision_score, recall_score, roc_auc_score)

from iot23 import config
from iot23.ml import features as F


# ------------------------------------------------------------------ data
def load_features(feat_dir: Path, scenario: str | None = None, cap: int | None = None, seed: int = 42) -> pd.DataFrame:
    files = sorted(feat_dir.glob("*.parquet")) + sorted(feat_dir.glob("*.csv"))
    seen, parts = set(), []
    for f in files:
        if f.stem in seen or (scenario and scenario not in f.stem):
            continue
        seen.add(f.stem)
        d = pd.read_parquet(f) if f.suffix == ".parquet" else pd.read_csv(f)
        if cap and len(d) > cap:
            d = d.sample(n=cap, random_state=seed)   # uniform: keeps the class ratio
        parts.append(d)
    if not parts:
        raise FileNotFoundError(f"no feature files in {feat_dir} - run `make ml-features`")
    return pd.concat(parts, ignore_index=True)


# ------------------------------------------------------------------ splits
def split_time(df: pd.DataFrame, test_frac: float = 0.3, purge_s: float = 120.0):
    cutoff = df.groupby("scenario")["ts"].quantile(1 - test_frac)
    cut = df["scenario"].map(cutoff)
    train = df[df["ts"] < cut - purge_s]
    test = df[df["ts"] >= cut]
    return train, test


def choose_test_scenarios(df: pd.DataFrame, test_frac: float = 0.3, seed: int = 42) -> list[str]:
    stats = df.groupby("scenario").agg(n=("y", "size"), pos=("y", "sum"))
    rng = np.random.default_rng(seed)
    target = test_frac * stats["n"].sum()
    chosen, rows, pos = [], 0, 0
    for sc in rng.permutation(stats.index.to_numpy()):
        if rows >= target and 0 < pos < rows:
            break
        chosen.append(sc)
        rows += stats.loc[sc, "n"]
        pos += stats.loc[sc, "pos"]
    return chosen


def split_scenario(df: pd.DataFrame, test_frac: float = 0.3, seed: int = 42, test_scenarios: list[str] | None = None):
    test_sc = test_scenarios or choose_test_scenarios(df, test_frac, seed)
    test = df[df["scenario"].isin(test_sc)]
    train = df[~df["scenario"].isin(test_sc)]
    for name, part in (("train", train), ("test", test)):
        if part["y"].nunique() < 2:
            raise ValueError(f"{name} side has a single class with held-out scenarios {sorted(test_sc)}; "
                             f"pass --test-scenarios or change --seed")
    return train, test, sorted(test_sc)


def split_random(df: pd.DataFrame, test_frac: float = 0.3, seed: int = 42):
    test = df.sample(frac=test_frac, random_state=seed)
    return df.drop(test.index), test


# ------------------------------------------------------------------ models / metrics
def make_model(name: str, y_train: np.ndarray, trees: int, seed: int, n_jobs: int):
    if name == "rf":
        return RandomForestClassifier(n_estimators=trees, min_samples_leaf=2, max_features="sqrt",
                                      class_weight="balanced_subsample", n_jobs=n_jobs, random_state=seed)
    if name == "xgb":
        from xgboost import XGBClassifier
        pos = max(int(y_train.sum()), 1)
        neg = max(int(len(y_train) - y_train.sum()), 1)
        return XGBClassifier(n_estimators=trees, max_depth=6, learning_rate=0.1, subsample=0.8,
                             colsample_bytree=0.8, tree_method="hist", scale_pos_weight=neg / pos,
                             eval_metric="aucpr", n_jobs=n_jobs, random_state=seed)
    if name == "dummy":
        return DummyClassifier(strategy="prior")
    raise ValueError(f"unknown model {name}")


def evaluate(y: np.ndarray, proba: np.ndarray, threshold: float = 0.5) -> dict:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)   # single-class y_true/y_pred warnings are expected here
        return _evaluate(y, proba, threshold)


def _evaluate(y: np.ndarray, proba: np.ndarray, threshold: float) -> dict:
    pred = (proba >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    both = len(np.unique(y)) == 2
    return {
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "balanced_accuracy": float(balanced_accuracy_score(y, pred)),
        "mcc": float(matthews_corrcoef(y, pred)),
        "pr_auc": float(average_precision_score(y, proba)) if both else None,
        "roc_auc": float(roc_auc_score(y, proba)) if both else None,
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "support": {"rows": int(len(y)), "malicious": int(y.sum()), "malicious_share": float(y.mean())},
        "threshold": threshold,
    }


def breakdowns(test: pd.DataFrame, pred: np.ndarray) -> tuple[pd.DataFrame, pd.DataFrame]:
    t = test[["scenario", "y", "attack_type"]].copy()
    t["pred"] = pred
    rows = []
    for sc, g in t.groupby("scenario"):
        pos, neg = g[g.y == 1], g[g.y == 0]
        rows.append({"scenario": sc, "rows": len(g), "malicious": len(pos),
                     "recall": float(pos.pred.mean()) if len(pos) else np.nan,
                     "false_positive_rate": float(neg.pred.mean()) if len(neg) else np.nan})
    by_sc = pd.DataFrame(rows)
    mal = t[t.y == 1].assign(attack_type=lambda d: d["attack_type"].fillna("unlabeled"))
    by_atk = (mal.groupby("attack_type").agg(rows=("pred", "size"), recall=("pred", "mean"))
                 .sort_values("rows", ascending=False).reset_index())
    return by_sc, by_atk


# ------------------------------------------------------------------ run
def md_table(df: pd.DataFrame) -> str:
    cols = list(df.columns)
    fmt = lambda v: f"{v:.4f}" if isinstance(v, float) else str(v)
    lines = ["| " + " | ".join(cols) + " |", "|" + "|".join("---" for _ in cols) + "|"]
    lines += ["| " + " | ".join(fmt(v) for v in row) + " |" for row in df.itertuples(index=False)]
    return "\n".join(lines)


def write_compare(results_root: Path) -> None:
    rows = []
    for m in sorted(results_root.glob("*/metrics.json")):
        j = json.loads(m.read_text(encoding="utf-8"))
        for model, r in j["models"].items():
            rows.append({"run": m.parent.name, "split": j["config"]["split"], "model": model,
                         "precision": r["precision"], "recall": r["recall"], "f1": r["f1"],
                         "pr_auc": r["pr_auc"] if r["pr_auc"] is not None else float("nan"),
                         "fpr": r["false_positive_rate"] if r["false_positive_rate"] is not None else float("nan"),
                         "test_rows": r["support"]["rows"]})
    if rows:
        (results_root / "compare.md").write_text(
            "# Model comparison across runs\n\n" + md_table(pd.DataFrame(rows)) + "\n", encoding="utf-8")


def run(args) -> dict:
    feat_dir = args.features_dir or args.input / "ml" / "features"
    if not any(feat_dir.glob("*.parquet")) and not any(feat_dir.glob("*.csv")):
        print("no feature files found, building them first ...")
        F.export_features(args.input, feat_dir, context=True)
    df = load_features(feat_dir, args.scenario, args.max_rows_per_scenario, args.seed)
    cols = [c for c in F.FEATURE_COLUMNS if not (args.no_context and c in F.CONTEXT_COLUMNS)]

    held_out = None
    if args.split == "time":
        train, test = split_time(df, args.test_frac, args.purge_seconds)
    elif args.split == "scenario":
        train, test, held_out = split_scenario(df, args.test_frac, args.seed,
                                               args.test_scenarios.split(",") if args.test_scenarios else None)
    else:
        print("WARNING: random split leaks neighbouring flows into the test set; scores are optimistic.")
        train, test = split_random(df, args.test_frac, args.seed)
    for name, part in (("train", train), ("test", test)):
        if part["y"].nunique() < 2:
            raise ValueError(f"{name} set has a single class ({len(part)} rows); check data / split settings")

    Xtr, ytr = train[cols].fillna(-1).to_numpy(np.float32), train["y"].to_numpy()
    Xte, yte = test[cols].fillna(-1).to_numpy(np.float32), test["y"].to_numpy()
    run_name = args.run_name or args.split
    res_dir = args.input / "ml" / "results" / run_name
    mod_dir = args.input / "ml" / "models" / run_name
    res_dir.mkdir(parents=True, exist_ok=True)
    mod_dir.mkdir(parents=True, exist_ok=True)

    out = {"config": {**{k: (str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()},
                      "features": cols, "held_out_scenarios": held_out,
                      "train_rows": len(train), "test_rows": len(test),
                      "train_malicious_share": float(ytr.mean()), "test_malicious_share": float(yte.mean()),
                      "created_at": datetime.now(timezone.utc).isoformat()},
           "models": {}}
    import joblib
    for name in ["dummy"] + args.models.split(","):
        model = make_model(name, ytr, args.trees, args.seed, args.n_jobs)
        t0 = time.perf_counter()
        model.fit(Xtr, ytr)
        fit_s = time.perf_counter() - t0
        t0 = time.perf_counter()
        proba = model.predict_proba(Xte)[:, 1]
        pred_s = time.perf_counter() - t0
        m = evaluate(yte, proba, args.threshold)
        m["fit_seconds"] = round(fit_s, 2)
        m["predict_ms_per_1000_rows"] = round(pred_s / len(Xte) * 1e6, 3)
        out["models"][name] = m
        print(f"{name:6s} P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f} "
              f"PR-AUC={m['pr_auc'] if m['pr_auc'] is None else round(m['pr_auc'], 4)} "
              f"FPR={m['false_positive_rate'] if m['false_positive_rate'] is None else round(m['false_positive_rate'], 5)} "
              f"(fit {fit_s:.1f}s)")
        if name == "dummy":
            continue
        by_sc, by_atk = breakdowns(test, (proba >= args.threshold).astype(int))
        by_sc.to_csv(res_dir / f"by_scenario_{name}.csv", index=False)
        by_atk.to_csv(res_dir / f"by_attack_{name}.csv", index=False)
        c = m["confusion"]
        pd.DataFrame([[c["tn"], c["fp"]], [c["fn"], c["tp"]]], index=["actual_benign", "actual_malicious"],
                     columns=["pred_benign", "pred_malicious"]).to_csv(res_dir / f"confusion_{name}.csv")
        imp = pd.DataFrame({"feature": cols, "importance": model.feature_importances_}).sort_values(
            "importance", ascending=False)
        imp.to_csv(res_dir / f"importance_{name}.csv", index=False)
        if name == "xgb":
            model.save_model(mod_dir / "xgb.json")
        else:
            joblib.dump(model, mod_dir / f"{name}.joblib", compress=3)

    (res_dir / "metrics.json").write_text(json.dumps(out, indent=2, default=str), encoding="utf-8")
    summary = pd.DataFrame([{"model": n, "precision": r["precision"], "recall": r["recall"], "f1": r["f1"],
                             "pr_auc": r["pr_auc"] if r["pr_auc"] is not None else float("nan"),
                             "fpr": r["false_positive_rate"] if r["false_positive_rate"] is not None else float("nan")}
                            for n, r in out["models"].items()])
    (res_dir / "metrics.md").write_text(
        f"# Run `{run_name}` (split: {args.split})\n\nTrain {len(train):,} rows ({ytr.mean():.1%} malicious), "
        f"test {len(test):,} rows ({yte.mean():.1%} malicious)."
        + (f" Held-out scenarios: {', '.join(held_out)}." if held_out else "") + "\n\n" + md_table(summary) + "\n",
        encoding="utf-8")
    write_compare(res_dir.parent)
    print(f"results: {res_dir}")
    return out


def parse_args(argv=None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input", type=Path, default=config.PROCESSED_DIR)
    ap.add_argument("--features-dir", type=Path)
    ap.add_argument("--scenario", help="only scenarios whose name contains this text")
    ap.add_argument("--split", choices=["time", "scenario", "random"], default="time")
    ap.add_argument("--test-frac", type=float, default=0.3)
    ap.add_argument("--purge-seconds", type=float, default=120.0)
    ap.add_argument("--test-scenarios", help="comma-separated scenarios to hold out (split=scenario)")
    ap.add_argument("--models", default="rf,xgb")
    ap.add_argument("--trees", type=int, default=200)
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--max-rows-per-scenario", type=int, help="uniform sample per scenario (memory/time)")
    ap.add_argument("--no-context", action="store_true", help="drop the window context features")
    ap.add_argument("--n-jobs", type=int, default=-1)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--run-name")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    run(parse_args(argv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
