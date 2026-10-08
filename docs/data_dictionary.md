# Data Dictionary — UNSW-NB15 (SOC-CoPilot)

**Project:** SOC Copilot — Capacity-Aware Adaptive Threat Triage  
**Review:** Review 3 Final Prototype  
**Member:** Shubham (Member 1 — Data & Preprocessing)  
**Dataset:** UNSW-NB15, training/testing CSV split (Kaggle mirror)  
**Source:** https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15  
**Original paper:** Moustafa, N., & Slay, J. (2015). "UNSW-NB15: a comprehensive data set for network intrusion detection systems."  

All attributes below are classified strictly into **REAL** (measured/derived directly from raw UNSW-NB15 network flows), **SIMULATED** (operational SOC context added for prototype demonstration), or **DERIVED / POLICY** (computed by our machine learning and triage models).

---

## 1. Metadata Columns

| Column | Type | Description | Source / Status |
|---|---|---|---|
| `id` → `alert_id` | int | Unique row/alert identifier, preserved unchanged for full traceability | **REAL** (UNSW-NB15 `id`) |
| `attack_cat` → `event_type` | categorical | Attack category label (`Normal`, `DoS`, `Exploits`, `Reconnaissance`, `Fuzzers`, `Generic`, `Backdoor`, `Analysis`, `Shellcode`, `Worms`) | **REAL** (Metadata for evaluation) |
| `label` | binary | Ground-truth binary intrusion indicator: `0` = normal traffic, `1` = attack | **REAL** (Metadata for evaluation) |

*Note: `alert_id`, `event_type`, and `label` are strictly evaluation metadata and are NEVER treated as input features for anomaly detection.*

---

## 2. Model Input Feature Columns (42 Features)

Continuous and categorical network flow attributes preprocessed for anomaly detection models (Isolation Forest / Local Outlier Factor):

| Column | Type | Description | Preprocessing Applied |
|---|---|---|---|
| `dur` | numeric | Record total duration | StandardScaler (mean 0, std 1) |
| `proto` | categorical | Transaction protocol (`tcp`, `udp`, etc.) | LabelEncoder / OrdinalEncoder |
| `service` | categorical | Network service (`http`, `ftp`, `dns`, etc.) | LabelEncoder / OrdinalEncoder |
| `state` | categorical | Transaction state (`FIN`, `CON`, `INT`, etc.) | LabelEncoder / OrdinalEncoder |
| `spkts` / `dpkts` | numeric | Source-to-destination / destination-to-source packet count | StandardScaler |
| `sbytes` / `dbytes` | numeric | Source-to-destination / destination-to-source byte count | StandardScaler |
| `rate` | numeric | Packet transfer rate | StandardScaler |
| `sttl` / `dttl` | numeric | Source / destination time-to-live | StandardScaler |
| `sload` / `dload` | numeric | Source / destination bits per second | StandardScaler |
| `sloss` / `dloss` | numeric | Source / destination packets dropped or retransmitted | StandardScaler |
| `sinpkt` / `dinpkt` | numeric | Source / destination inter-packet arrival time (ms) | StandardScaler |
| `sjit` / `djit` | numeric | Source / destination jitter (ms) | StandardScaler |
| `swin` / `dwin` | numeric | Source / destination TCP window advertisement | StandardScaler |
| `stcpb` / `dtcpb` | numeric | Source / destination TCP base sequence number | StandardScaler |
| `tcprtt` | numeric | TCP round-trip time | StandardScaler |
| `synack` | numeric | Time between SYN and SYN_ACK packets | StandardScaler |
| `ackdat` | numeric | Time between SYN_ACK and ACK packets | StandardScaler |
| `smean` / `dmean` | numeric | Mean packet size from source / destination | StandardScaler |
| `trans_depth` | numeric | HTTP pipelined transaction depth | StandardScaler |
| `response_body_len` | numeric | Actual HTTP response body length | StandardScaler |
| `ct_srv_src`, `ct_srv_dst` | numeric | Connection count by service to source / destination | StandardScaler |
| `ct_state_ttl` | numeric | Connection count matching state and ttl | StandardScaler |
| `ct_dst_ltm`, `ct_src_ltm` | numeric | Connection count to same destination / source in last 100 connections | StandardScaler |
| `ct_src_dport_ltm` | numeric | Connection count by source IP and destination port | StandardScaler |
| `ct_dst_sport_ltm` | numeric | Connection count by destination IP and source port | StandardScaler |
| `ct_dst_src_ltm` | numeric | Connection count between same source-destination pair | StandardScaler |
| `is_ftp_login` | binary | Whether FTP session was authenticated | StandardScaler |
| `ct_ftp_cmd` | numeric | Number of FTP commands in session | StandardScaler |
| `ct_flw_http_mthd` | numeric | Number of HTTP methods used (GET/POST) | StandardScaler |
| `is_sm_ips_ports` | binary | Whether source/destination IP and port match | StandardScaler |

---

## 3. Anomaly & Detection Columns

| Column | Type | Range | Description | Source / Status |
|---|---|---|---|---|
| `anomaly_prediction` | categorical | `{1, -1}` | Model classification: `1` = normal inlier, `-1` = anomalous outlier | **DERIVED** (Isolation Forest) |
| `anomaly_score` | float | $[-\infty, +\infty]$ | Continuous outlier score: higher values indicate stronger deviation | **DERIVED** ($- \text{decision\_function}$) |
| `lof_prediction` | categorical | `{1, -1}` | Alternative model classification: `1` = normal, `-1` = outlier | **DERIVED** (Local Outlier Factor) |
| `lof_score` | float | $[0, +\infty]$ | Alternative continuous local density outlier score | **DERIVED** ($- \text{negative\_outlier\_factor\_}$) |

---

## 4. Operational SOC Context Columns

| Column | Type | Range | Description | Source / Status |
|---|---|---|---|---|
| `severity` | float | $[0.0, 1.0]$ | Heuristic event severity based on threat family | **SIMULATED SOC CONTEXT** |
| `asset_criticality` | float | $[0.0, 1.0]$ | Target asset importance (CMDB tier rating) | **SIMULATED SOC CONTEXT** |
| `soc_queue_size` | int | $\ge 0$ | Number of pending alerts in analyst queue | **SIMULATED SOC CONTEXT** |
| `available_analysts` | int | $\ge 0$ | Number of active Tier-1/Tier-2 analysts | **SIMULATED SOC CONTEXT** |
| `current_workload` | float | $[0.0, 1.0]$ | Aggregate analyst utilization ratio | **SIMULATED SOC CONTEXT** |
| `investigation_capacity` | int | $> 0$ | Estimated alerts investigateable in current shift | **SIMULATED SOC CONTEXT** |
| `soc_capacity_pressure` | float | $[0.0, 1.0]$ | Unified capacity pressure metric | **DERIVED** (Capacity formula) |

---

## 5. Triage Decision Columns

| Column | Type | Values | Description | Source / Status |
|---|---|---|---|---|
| `risk_score` | float | $[0.0, 100.0]$ | Composite multi-factor cybersecurity risk score | **DERIVED** (Weighted formula) |
| `risk_level` | categorical | `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` | Standardized categorical risk tier | **DERIVED** (Risk thresholds) |
| `triage_action` | categorical | `RESOLVE`, `DEFER`, `ESCALATE` | Final operational disposition | **POLICY** (Capacity-aware decision) |
| `triage_reason` | string | Free text | Transparent, human-readable triage explanation | **POLICY** (Explainability engine) |

---

## 6. Preprocessing Transformations Applied

| Step | Applied to |
|---|---|
| Missing value imputation (training median) | All numeric feature columns |
| Missing value imputation ("unknown") | All categorical feature columns |
| Duplicate row removal | Entire dataset |
| Skewed distribution transformation (`log1p`) | Non-negative numeric features with skewness > 2.0 |
| Ordinal / Label encoding (unseen values mapped safely) | `proto`, `service`, `state` |
| Standard scaling (fit on train only) | All transformed feature columns |

`alert_id`, `event_type`, and `label` are carried through unscaled/unencoded since they are metadata, not model input.

> **CRITICAL ARCHITECTURAL CONTRACT**: `event_type` contains the ground-truth attack category (`attack_cat`). It is retained strictly as post-triage evaluation metadata. It must **NEVER** be used as an input feature to anomaly detection, risk scoring, or triage decision policies, as doing so introduces circular ground-truth label leakage into operational decisions.
