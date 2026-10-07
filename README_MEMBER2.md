# Member 2 — Anomaly Detection & Model Comparison

## Responsibility
Member 2 is responsible for unsupervised anomaly detection and empirical benchmarking between alternative models. The module answers the question: *"Does this security event look statistically anomalous relative to normal baseline traffic?"*

## Review 3 Deliverables
1. **Primary Baseline Model (Isolation Forest)**: Implemented in `src/detection/anomaly_detector.py`, outputting continuous anomaly scores $- \text{decision\_function}(X)$ and discrete predictions ($1 = \text{inlier}, -1 = \text{outlier}$).
2. **Alternative Model Comparison (Local Outlier Factor)**: Implemented in `src/detection/model_comparison.py`, providing head-to-head empirical benchmarking on identical preprocessed matrices.
3. **Empirical Benchmarking Matrix**:
   - Evaluated both models on identical preprocessed UNSW-NB15 sample ($N=60, D=42$).
   - Measured metrics: TP, FP, FN, TN, Precision, Recall, F1-Score, False Positive Rate, and anomaly rate.
   - Result:
     - Isolation Forest: Precision = 0.6667, Recall = 0.2000, F1 = 0.3077, FPR = 0.1000.
     - Local Outlier Factor: Precision = 0.6667, Recall = 0.2000, F1 = 0.3077, FPR = 0.1000.
4. **Engineering Selection Rationale**:
   - Isolation Forest chosen for runtime inference due to $O(n)$ average tree partition scaling and standalone model persistence (inductive).
   - LOF requires $O(n^2)$ pairwise distance calculations and stores all background training instances (transductive).

## Files & Modules
- `src/detection/anomaly_detector.py`: Primary Isolation Forest trainer and predictor.
- `src/detection/model_comparison.py`: Model comparison suite running IF vs LOF.
- `tests/test_detection.py`: Unit tests for Isolation Forest (5 tests).
- `tests/test_model_comparison.py`: Unit tests for model comparison suite (5 tests).

## Verification
```bash
python -m pytest tests/test_detection.py tests/test_model_comparison.py -v
```
All 10 unit tests pass.
