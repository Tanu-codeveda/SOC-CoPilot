import pandas as pd

from src.triage.triage_engine import (
    SOCState,
    baseline_triage,
    triage_alerts
)


def calculate_triage_metrics(results: pd.DataFrame) -> dict:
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


def high_risk_coverage(results: pd.DataFrame) -> float:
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


def evaluate_scenarios(
    alerts: pd.DataFrame
) -> pd.DataFrame:
    """
    Evaluate baseline and capacity-aware triage
    under multiple SOC workload scenarios.

    The exact same alert set is used for every scenario.
    """

    scenarios = {
        "normal": SOCState(
            queue_size=5,
            available_analysts=5,
            current_workload=0.20,
            investigation_capacity=50
        ),
        "busy": SOCState(
            queue_size=40,
            available_analysts=3,
            current_workload=0.60,
            investigation_capacity=50
        ),
        "overloaded": SOCState(
            queue_size=100,
            available_analysts=1,
            current_workload=0.95,
            investigation_capacity=5
        )
    }

    rows = []

    baseline = baseline_triage(alerts)

    for scenario_name, soc_state in scenarios.items():
        proposed = triage_alerts(
            alerts,
            soc_state
        )

        baseline_metrics = calculate_triage_metrics(
            baseline
        )

        proposed_metrics = calculate_triage_metrics(
            proposed
        )

        rows.append({
            "scenario": scenario_name,
            "method": "baseline",
            **baseline_metrics,
            "high_risk_coverage":
                high_risk_coverage(baseline)
        })

        rows.append({
            "scenario": scenario_name,
            "method": "capacity_aware",
            **proposed_metrics,
            "high_risk_coverage":
                high_risk_coverage(proposed)
        })

    return pd.DataFrame(rows)
def export_scenario_results(
    alerts: pd.DataFrame,
    output_path: str
) -> pd.DataFrame:
    """
    Evaluate all SOC scenarios and export the results to CSV.
    """
    results = evaluate_scenarios(alerts)
    results.to_csv(output_path, index=False)
    return results
def export_scenario_chart(
    results: pd.DataFrame,
    output_path: str
) -> None:
    import matplotlib.pyplot as plt

    pivot = results.pivot(
        index="scenario",
        columns="method",
        values="escalated"
    )

    ax = pivot.plot(kind="bar")
    ax.set_title("Escalated Alerts by SOC Scenario")
    ax.set_xlabel("SOC Scenario")
    ax.set_ylabel("Escalated Alerts")
    plt.tight_layout()
    plt.savefig(output_path)
    plt.close()