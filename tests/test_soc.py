"""
Unit tests for Member 3: SOC State & Capacity Module (Review 3 Finalized)
Run with: pytest tests/test_soc.py -v
"""

import pytest
from src.soc.soc_state import (
    SOCState,
    calculate_capacity_pressure,
    get_scenario,
    get_soc_state,
    get_all_scenarios,
    get_all_soc_scenarios,
    validate_soc_state,
)


def test_soc_state_creation_and_validation():
    state = SOCState(
        queue_size=10,
        available_analysts=4,
        current_workload=0.4,
        investigation_capacity=40,
        name="TEST"
    )
    assert state.queue_size == 10
    assert state.available_analysts == 4
    assert state.current_workload == 0.4
    assert state.investigation_capacity == 40

    with pytest.raises(ValueError, match="queue_size cannot be negative"):
        SOCState(-1, 2, 0.5, 10)

    with pytest.raises(ValueError, match="available_analysts cannot be negative"):
        SOCState(10, -1, 0.5, 10)

    with pytest.raises(ValueError, match="workload must be bounded"):
        SOCState(10, 2, 1.5, 10)

    with pytest.raises(ValueError, match="investigation_capacity must be strictly greater"):
        SOCState(10, 2, 0.5, 0)


def test_validate_soc_state_function():
    # Valid call should not raise
    validate_soc_state(queue_size=10, available_analysts=2, workload=0.5, investigation_capacity=20)

    with pytest.raises(ValueError):
        validate_soc_state(queue_size=-5, available_analysts=2, workload=0.5, investigation_capacity=20)


def test_capacity_pressure_calculation():
    normal = SOCState(10, 5, 0.2, 50)
    assert calculate_capacity_pressure(normal) == 0.2

    overloaded = SOCState(90, 1, 0.9, 30)
    assert calculate_capacity_pressure(overloaded) == 1.0

    zero_analysts = SOCState(5, 0, 0.2, 50)
    assert calculate_capacity_pressure(zero_analysts) == 1.0


def test_predefined_scenarios():
    scenarios = get_all_scenarios()
    assert "NORMAL" in scenarios
    assert "BUSY" in scenarios
    assert "OVERLOADED" in scenarios

    normal = get_scenario("NORMAL")
    overloaded = get_scenario("OVERLOADED")

    assert calculate_capacity_pressure(normal) < calculate_capacity_pressure(overloaded)

    # Test alias and case insensitivity
    assert get_soc_state("normal").queue_size == normal.queue_size
    assert len(get_all_soc_scenarios()) == 3

    with pytest.raises(ValueError, match="Unknown scenario"):
        get_scenario("NON_EXISTENT")
