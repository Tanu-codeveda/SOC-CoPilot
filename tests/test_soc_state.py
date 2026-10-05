import pytest

from src.triage.soc_state import (
    get_soc_state,
    get_all_soc_scenarios,
    validate_soc_state,
    calculate_capacity_pressure,
)


def test_normal_scenario():
    state = get_soc_state("Normal")

    assert state["queue_size"] == 10
    assert state["available_analysts"] == 5
    assert state["workload"] == 0.30
    assert state["investigation_capacity"] == 10


def test_busy_scenario():
    state = get_soc_state("Busy")

    assert state["queue_size"] == 30
    assert state["available_analysts"] == 3
    assert state["workload"] == 0.70
    assert state["investigation_capacity"] == 5


def test_overloaded_scenario():
    state = get_soc_state("Overloaded")

    assert state["queue_size"] == 60
    assert state["available_analysts"] == 1
    assert state["workload"] == 0.95
    assert state["investigation_capacity"] == 2


def test_all_scenarios():
    scenarios = get_all_soc_scenarios()

    assert "Normal" in scenarios
    assert "Busy" in scenarios
    assert "Overloaded" in scenarios


def test_invalid_scenario():
    with pytest.raises(ValueError):
        get_soc_state("Unknown")


def test_invalid_negative_queue():
    with pytest.raises(ValueError):
        validate_soc_state(
            queue_size=-1,
            available_analysts=5,
            workload=0.30,
            investigation_capacity=10,
        )


def test_invalid_workload():
    with pytest.raises(ValueError):
        validate_soc_state(
            queue_size=10,
            available_analysts=5,
            workload=1.5,
            investigation_capacity=10,
        )


def test_capacity_pressure():
    pressure = calculate_capacity_pressure(
        queue_size=30,
        investigation_capacity=5,
    )

    assert pressure == 6.0


def test_zero_investigation_capacity():
    pressure = calculate_capacity_pressure(
        queue_size=10,
        investigation_capacity=0,
    )

    assert pressure == float("inf")