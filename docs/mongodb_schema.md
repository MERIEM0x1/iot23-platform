# MongoDB data model

Database `iot23`, three collections.

## `flows` - one document per network flow
```
_id            "CTU-IoT-Malware-Capture-1-1:CdZ3xK2"   scenario:uid (natural key, makes loads idempotent)
scenario, uid, ts (Date, UTC)
src {ip, port}   dst {ip, port}
proto, service, conn_state, history, duration
orig {bytes, pkts, ip_bytes}   resp {bytes, pkts, ip_bytes}
missed_bytes, local_orig, local_resp, tunnel_parents
label ("Benign" | "Malicious"), is_malicious (bool), attack_type
prov {source_file, sha256, row_no, parser_version, ingested_at, run_id}
```
Design choices
- **One document per flow**, not per host or per window: flows are immutable facts, and every other view (graph, counters, features) can be derived from them.
- **Nested `src` / `dst` / `orig` / `resp`**: groups fields that are always used together and keeps index keys readable (`src.ip`).
- **Null fields are omitted**: Zeek logs are sparse (`-`), omitting saves storage; aggregations such as `$sum` / `$avg` ignore missing values.
- **`label` + `is_malicious`**: the string keeps the dataset's vocabulary, the boolean is cheap to filter and is what the partial index uses.
- **Provenance in every document**: which raw file (and its SHA-256), which row, which parser version, which load run. Any anomaly in a result can be traced back to the source line.
- A `$jsonSchema` validator rejects wrong types, ports outside 0-65535, negative sizes, unknown labels and missing provenance (`validationAction: error`). Disable with `--no-validator` to measure its cost.

## `scenarios` - one document per capture
Parser quality summary (rows read/kept, drops by reason, label and attack-type counts, time range, SHA-256) plus load info. Lets the dashboard show class balance without scanning `flows`.

## `ingestion_runs` - one document per loader run
Throughput (docs/s), index strategy used (`first` / `after` / `none`), validator on/off, per-scenario results. Source for the ingestion benchmark.

## Indexes (`schema.INDEXES`)
| Name | Keys | Serves |
|---|---|---|
| `ix_scenario_ts` | scenario, ts | timeline of one capture, ordered replay |
| `ix_ts` | ts | time windows across all captures |
| `ix_src_ip_ts` | src.ip, ts | host profile, top talkers |
| `ix_dst_ip_ts` | dst.ip, ts | victims, C&C servers |
| `ix_label_attack` | label, attack_type | class balance, attack filters |
| `ix_proto_dstport` | proto, dst.port | service / port analysis |
| `ix_attackers_partial` | src.ip, attack_type where is_malicious | small index for attacker lookups |

Trade-off to discuss in the report: each index speeds reads but slows ingestion and uses disk. Measure both with `make mongo` options (`--indexes-first`, `--no-indexes`) and `make bench-mongo`.

## Aggregation queries (`iot23.mongo.queries`)
`class_balance`, `top_talkers`, `attacks_per_protocol`, `flows_over_time`, `top_dst_ports_malicious`, `conn_state_by_label`, `traffic_stats_by_label`, `attack_type_profile`, `malicious_ratio_per_host`, `scan_candidates`.
