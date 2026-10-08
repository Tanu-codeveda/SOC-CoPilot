# Dataset & Preprocessing Limitations — UNSW-NB15

**Project:** SOC Copilot — Capacity-Aware Adaptive Threat Triage  
**Review:** Review 3 Final Prototype  
**Member:** Shubham (Member 1 — Data & Preprocessing)  

This document provides transparent, academically honest documentation of known dataset characteristics, preprocessing trade-offs, and operational limitations for Review 3.

---

## 1. Dataset-Level Characteristics & Limitations

1. **Synthetic / Testbed Network Capture:**  
   UNSW-NB15 was created in a simulated testbed environment (IXIA PerfectStorm at the Cyber Range Lab of UNSW Canberra). Although it reflects modern attack categories (Exploits, DoS, Reconnaissance, Fuzzers, etc.), synthetic network conditions may not exhibit the non-stationary background noise, user behavior drift, or complex traffic distributions of live enterprise environments.

2. **Absence of Live Wall-Clock Timestamps:**  
   While the dataset includes record duration (`dur`) and inter-arrival features (`sinpkt`, `dinpkt`), it does not contain absolute calendar timestamps. Consequently, real-time alert arrival bursts and temporal queueing cannot be replayed directly from the raw PCAP logs; operational SOC queue dynamics are modeled using controlled deterministic scenarios (`NORMAL`, `BUSY`, `OVERLOADED`).

3. **Absence of Native Organizational Context:**  
   Network packet captures do not natively record enterprise CMDB metadata, such as business mission criticality of destination servers or SOC incident severity ratings. In this prototype, `severity` and `asset_criticality` are explicitly labeled as **SIMULATED SOC CONTEXT** to emulate how an enterprise SIEM enriches raw telemetry before triage.

4. **Class Imbalance & Label Definitions:**  
   Ground-truth labels (`label` and `attack_cat`) were generated based on experimental attack schedules. As with intrusion detection datasets, rare attack families (e.g., Worms, Shellcode) have limited representation relative to Generic attacks or benign flows.

5. **Dataset Age:**  
   Recorded in 2015; while standard for intrusion detection research, it does not encompass recent threat vectors such as cloud-native API abuse, serverless exploits, or contemporary living-off-the-land techniques.

---

## 2. Preprocessing Methodology & Design Decisions

1. **Train-Only Preprocessing Calibration & Leakage Prevention:**  
   Imputation medians, skewed column selection (`log1p`), categorical encoders, and `StandardScaler` are fit strictly on the training split (`UNSW_NB15_training-set.csv`) and persisted. Test splits and incoming alert streams are transformed using these frozen statistics, guaranteeing zero data leakage between train and test splits. For self-contained sample execution (`sample_unsw.csv`), the preprocessor fits directly on the sample when no training state exists.

2. **Categorical Feature Encoding:**  
   Categorical flow features (`proto`, `service`, `state`) use ordinal / label encoding with unseen categories safely mapped to an unknown bin (or `-1`). This maintains a fixed 42-feature input matrix suitable for decision-tree partitioning in Isolation Forest without combinatorial dimensionality explosion.

3. **Missing Value Imputation:**  
   Missing numeric values are imputed with median values (robust to heavy-tailed network distribution outliers); missing categorical strings are filled with `"unknown"`.

4. **Alert ID Traceability:**  
   The raw dataset contains an integer `id` column. Preprocessing guarantees 1:1 traceability by preserving `id` exactly as `alert_id`. If `id` is missing in a raw dataset, the preprocessor raises an explicit `ValueError` rather than silently generating arbitrary surrogate keys.
