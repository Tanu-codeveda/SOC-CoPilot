import pandas as pd


def calculate_triage_metrics(
    results: pd.DataFrame
) -> dict:

    total_alerts = len(results)

    if total_alerts == 0:
        return {
            "total_alerts": 0,
            "resolved": 0,
            "deferred": 0,
            "escalated": 0,
            "alert_reduction": 0.0
        }

    resolved = (
        results["triage_action"] == "RESOLVE"
    ).sum()

    deferred = (
        results["triage_action"] == "DEFER"
    ).sum()

    escalated = (
        results["triage_action"] == "ESCALATE"
    ).sum()

    handled = resolved + deferred

    alert_reduction = handled / total_alerts

    return {
        "total_alerts": total_alerts,
        "resolved": int(resolved),
        "deferred": int(deferred),
        "escalated": int(escalated),
        "alert_reduction": float(alert_reduction)
    }


def high_risk_coverage(
    results: pd.DataFrame
) -> float:

    high_risk = results[
        results["risk_level"].isin(
            ["HIGH", "CRITICAL"]
        )
    ]

    if len(high_risk) == 0:
        return 0.0

    escalated = (
        high_risk["triage_action"] == "ESCALATE"
    ).sum()

    return float(
        escalated / len(high_risk)
    )


def compare_methods(
    baseline: pd.DataFrame,
    proposed: pd.DataFrame
) -> pd.DataFrame:

    baseline_metrics = calculate_triage_metrics(
        baseline
    )

    proposed_metrics = calculate_triage_metrics(
        proposed
    )

    baseline_metrics["high_risk_coverage"] = (
        high_risk_coverage(baseline)
    )

    proposed_metrics["high_risk_coverage"] = (
        high_risk_coverage(proposed)
    )

    return pd.DataFrame(
        [baseline_metrics, proposed_metrics],
        index=[
            "baseline",
            "capacity_aware"
        ]
    )
