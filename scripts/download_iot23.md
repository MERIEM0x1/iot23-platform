# Getting the data (do NOT use Kaggle CSVs)

1. Download the original IoT-23 dataset from the Stratosphere Lab (stratosphereips.org, "IoT-23 dataset").
   The labeled-flows archive is enough; the full pcap archive is not needed.
2. Extract each scenario's `conn.log.labeled` into `data/raw/<scenario>/`.
3. Run `make ingest`.
