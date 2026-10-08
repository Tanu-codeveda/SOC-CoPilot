# Member 1 — Shubham: Data & Preprocessing

**Module:** Dataset selection, cleaning, encoding, scaling, and standardization
**Status:** Finalized for Review 3

## 1. Dataset

**Name:** UNSW-NB15 (network intrusion detection dataset)
**Source:** https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15
**Files used:** `UNSW_NB15_training-set.csv`, `UNSW_NB15_testing-set.csv`
**Original paper:** Moustafa, N., & Slay, J. (2015). "UNSW-NB15: a comprehensive
data set for network intrusion detection systems."

**Why this dataset:** UNSW-NB15 reflects modern, realistic attack categories
(DoS, Exploits, Reconnaissance, Fuzzers, Generic, Backdoor, Analysis,
Shellcode, Worms) alongside normal traffic, with 45 features per record. It's
more current than older benchmarks like NSL-KDD, and more manageable in size
than larger datasets like CICIDS2017, making it well-suited to a student
project timeline.

**Dataset size:**
- Training split: 82,332 records
- Testing split: 175,341 records
- 45 columns per record (metadata + features)

Full column-by-column documentation, including which fields are real vs
simulated, is in [`docs/data_dictionary.md`](docs/data_dictionary.md).
Known dataset and preprocessing limitations are documented in
[`docs/dataset_limitations.md`](docs/dataset_limitations.md).

## 2. What This Module Does

`src/preprocessing/preprocess.py` takes the raw UNSW-NB15 CSV and produces a
clean, standardized DataFrame that Member 2's anomaly detector consumes
directly. Specifically, it:

1. Loads the raw CSV
2. Removes duplicate rows
3. Fills missing values — median for numeric columns, `"unknown"` for
   categorical columns
4. Separates metadata (`id`, `attack_cat`, `label`) from model features, so
   the ground-truth label is never accidentally used as a training feature
5. Encodes categorical features (`proto`, `service`, `state`) into numeric
   form using `OrdinalEncoder` (with unseen categories mapped to `-1`)
6. Scales all numeric feature columns using `StandardScaler` (mean 0,
   std 1) calibrated strictly on the training set, so no single feature dominates due to raw scale
7. Renames columns to the shared project schema: `id` → `alert_id`,
   `attack_cat` → `event_type`
8. Saves the processed output and a preprocessing statistics JSON
   (row counts, duplicates removed, missing values filled, etc.) for
   reproducibility and reporting

## 3. Review 3 Changes

- **Fixed brittle relative paths.** The script now resolves the project
  root automatically from its own file location, so it runs correctly
  regardless of which folder it's launched from — it no longer depends on
  being run from inside `src/preprocessing/`.
- **Added preprocessing statistics logging.** Every run saves a JSON file
  (`*_preprocessing_stats.json`) recording raw/final row counts, duplicates
  removed, missing values filled per column, and which columns were
  encoded/scaled — this is the evidence trail for the final report.
- **Guaranteed alert traceability.** `alert_id` is preserved unchanged from
  the raw `id` column (not regenerated), so any row anywhere later in the
  pipeline — anomaly score, risk score, triage decision — can always be
  traced back to its original raw record. Verified by a dedicated test.
- **Added a reproducible sample dataset.** `src/preprocessing/generate_sample.py`
  creates a stratified 1000-row sample (`data/samples/sample_unsw.csv`,
  fixed random seed) so the pipeline and tests run immediately without
  requiring every teammate to manually download the full dataset.
- **Fixed a pipeline integration bug.** `src/pipeline.py` expected a
  `DEFAULT_SAMPLE_PATH` constant and a default value for `raw_path` that
  didn't previously exist in this module, causing a `TypeError` when run
  end-to-end. Both are now provided, with `raw_path` defaulting to the
  sample dataset when not explicitly given.

## 4. Output Schema

| Column | Type | Role |
|---|---|---|
| `alert_id` | int | Metadata — traceable to raw `id` |
| `event_type` | string | Metadata — attack category, for evaluation only |
| `label` | binary | Metadata — ground truth (0=normal, 1=attack), for evaluation only |
| *(42 other columns)* | numeric | Model input features — encoded/scaled |

`label` and `event_type` must **not** be used as model input features or triage inputs —
doing so introduces circular ground-truth label leakage.


## 5. How to Run

### Setup
```bash
git clone https://github.com/Tanu-codeveda/SOC-CoPilot.git
cd SOC-CoPilot
python -m venv venv
venv\Scripts\activate        # Windows; use source venv/bin/activate on Mac/Linux
pip install -r requirements.txt
```

### Option A — Run against the full dataset
1. Download `UNSW_NB15_training-set.csv` and `UNSW_NB15_testing-set.csv`
   from the Kaggle link above
2. Place both files in `data/raw/`
3. Run:
   ```bash
   python src/preprocessing/preprocess.py
   ```

### Option B — Run against the reproducible sample (no download needed)
```bash
python src/preprocessing/generate_sample.py   # generates data/samples/sample_unsw.csv (first time only)
python src/preprocessing/preprocess.py --use-sample
```

### Run tests
```bash
python -m pytest tests/test_preprocess.py -v
```
8 tests covering: required columns present, no missing values, unique
`alert_id`, no duplicate rows, alert traceability, feature columns are
numeric, output/stats files save correctly.

## 6. Testing Summary

| Test | Verifies |
|---|---|
| `test_output_has_required_columns` | `alert_id`, `event_type`, `label` present |
| `test_no_missing_values` | Zero nulls in processed output |
| `test_alert_id_is_unique` | No duplicate alert IDs |
| `test_no_duplicate_rows` | No duplicate records |
| `test_alert_id_traceability` | `alert_id` matches raw `id` exactly |
| `test_feature_columns_are_numeric` | All non-metadata columns are numeric (required for Isolation Forest) |
| `test_output_saved_to_disk` | Output CSV writes correctly |
| `test_stats_saved_to_disk` | Stats JSON writes correctly |

All 8 pass. Full project test suite (34 tests across all modules) also
passes with this module integrated.

## 7. Known Limitations

See [`docs/dataset_limitations.md`](docs/dataset_limitations.md) for the
full list. Summary: UNSW-NB15 is lab-generated (not live production
traffic), has no real timestamps for live simulation, shows class
imbalance toward normal traffic, and contains no organizational context
(asset criticality, severity) — any such context used later in the
pipeline (Member 3) is explicitly simulated and documented as such.
