import json

import pandas as pd

from iot23.ingest.parse_conn_log import (infer_scenario, plan_columns, process_file,
                                         write_summary, main, OUT_COLS)


def test_infer_scenario(raw_tree):
    root, f = raw_tree
    assert infer_scenario(f, root) == "CTU-IoT-Malware-Capture-9-1"


def test_plan_columns_combined_and_tab_variants():
    fields = ["ts", "uid", "tunnel_parents   label   detailed-label"]
    assert plan_columns(fields, "1\tu\t(empty)   Benign   -") == (["ts", "uid", "_tail"], "_tail")
    names, tail = plan_columns(fields, "1\tu\t(empty)\tBenign\t-")  # 3 tab-separated at the end
    assert names == ["ts", "uid", "tunnel_parents", "label", "detailed-label"] and tail is None


def test_process_file_cleaning(raw_tree, tmp_path):
    root, f = raw_tree
    out = tmp_path / "out"
    rep = process_file(f, root, out, fmt="both", chunk_rows=4)  # tiny chunks: exercise chunk logic

    assert rep["scenario"] == "CTU-IoT-Malware-Capture-9-1"
    assert len(rep["sha256"]) == 64
    assert rep["rows_read"] == 12                      # 12 parseable rows (blank + #close skipped)
    assert rep["drops"]["missing_required_field"] == 2   # missing ts + 'garbage' line
    assert rep["drops"]["invalid_label"] == 1
    assert rep["drops"]["port_out_of_range"] == 1
    # duplicate CAAA1 sits in a different chunk -> detected as cross-chunk duplicate, not dropped
    assert rep["duplicate_uid_across_chunks"] == 1
    assert rep["lines"]["blank"] == 1
    assert rep["fixes"]["negative_duration_nullified"] == 1
    assert rep["fixes"]["negative_orig_bytes_nullified"] == 1
    assert rep["fixes"]["type_error_orig_p"] == 1
    assert rep["fixes"]["flag_malicious_without_attack_type"] == 1

    df = pd.read_csv(out / "flows" / "CTU-IoT-Malware-Capture-9-1.csv")
    assert list(df.columns) == OUT_COLS
    assert len(df) == rep["rows_kept"] == 8
    assert set(df["label"]) == {"Benign", "Malicious"}
    assert df.loc[df.uid == "CAAA3", "label"].item() == "Benign"
    assert df.loc[df.uid == "CAAA4", "detailed_label"].item() == "PartOfAHorizontalPortScan"
    assert pd.isna(df.loc[df.uid == "CAAA2", "duration"].item())
    assert df.loc[df.uid == "CAAA2", "is_malicious"].item() == 0
    assert df["is_malicious"].sum() == df["label"].eq("Malicious").sum()

    pq = pd.read_parquet(out / "flows" / "CTU-IoT-Malware-Capture-9-1.parquet")
    assert len(pq) == len(df)
    import pyarrow.parquet as papq
    schema = papq.read_schema(out / "flows" / "CTU-IoT-Malware-Capture-9-1.parquet")
    assert str(schema.field("orig_p").type) == "int64" and str(schema.field("ts").type) == "double"


def test_summary_and_cli(raw_tree, tmp_path):
    root, _ = raw_tree
    out = tmp_path / "out"
    assert main(["--input", str(root), "--output", str(out)]) == 0
    md = (out / "quality_report.md").read_text()
    assert "CTU-IoT-Malware-Capture-9-1" in md
    # second run is a no-op that reuses the stored quality report
    assert main(["--input", str(root), "--output", str(out)]) == 0
    assert json.loads((out / "quality" / "CTU-IoT-Malware-Capture-9-1.json").read_text())["rows_read"] == 12


def test_tab_separated_tail(tmp_path):
    from conftest import HEADER_COMBINED, flow
    d = tmp_path / "raw" / "CTU-Honeypot-Capture-4-1"
    d.mkdir(parents=True)
    hdr = HEADER_COMBINED.replace("tunnel_parents   label   detailed-label", "tunnel_parents\tlabel\tdetailed-label")
    line = flow(1.0, "U1", tail="(empty)\tMalicious\tOkiru")
    (d / "conn.log.labeled").write_text(hdr + line)
    rep = process_file(d / "conn.log.labeled", tmp_path / "raw", tmp_path / "o")
    assert rep["rows_kept"] == 1 and rep["attack_types"] == {"Okiru": 1}
