import sys
import os

sys.path.append(
    os.path.dirname(
        os.path.dirname(
            os.path.abspath(__file__)
        )
    )
)

import pandas as pd

from src.triage.triage_engine import (
    SOCState,
    triage_alerts
)

from src.evaluation.evaluate import (
    calculate_triage_metrics,
    high_risk_coverage
)


alerts = pd.DataFrame({
    "alert_id": [
        "A001",
        "A002",
        "A003",
        "A004",
        "A005"
    ],
    "risk_score": [
        95,
        82,
        67,
        45,
        18
    ],
    "risk_level": [
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "MEDIUM",
        "LOW"
    ]
})


normal_soc = SOCState(
    queue_size=5,
    available_analysts=5,
    current_workload=0.30,
    investigation_capacity=50
)


overloaded_soc = SOCState(
    queue_size=80,
    available_analysts=1,
    current_workload=0.95,
    investigation_capacity=10
)


print("=== NORMAL SOC ===")

normal_results = triage_alerts(
    alerts,
    normal_soc
)

print(
    normal_results[
        [
            "alert_id",
            "risk_level",
            "triage_action",
            "triage_reason"
        ]
    ]
)


print("\n=== OVERLOADED SOC ===")

overloaded_results = triage_alerts(
    alerts,
    overloaded_soc
)

print(
    overloaded_results[
        [
            "alert_id",
            "risk_level",
            "triage_action",
            "triage_reason"
        ]
    ]
)


print("\n=== METRICS ===")

print(
    calculate_triage_metrics(
        overloaded_results
    )
)

print(
    "High-risk coverage:",
    high_risk_coverage(
        overloaded_results
    )
)
