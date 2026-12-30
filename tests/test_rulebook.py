import pytest

from anchor.rulebook import apply_policy, broken_mappings, load_rules


def test_rules_load_and_sec007_has_a_detector():
    assert load_rules()["SEC-007"]["detector"] == "shell_execution"


def test_every_mapping_points_to_a_real_rule():
    assert broken_mappings(load_rules()) == []


def test_policy_can_lower_to_the_floor(tmp_path):
    policy = tmp_path / "policy.anchor"
    policy.write_text("rules:\n  SEC-007: error\n")
    assert apply_policy(load_rules(), policy)["SEC-007"]["severity"] == "error"


@pytest.mark.parametrize("text", ["SEC-007: warning", "SEC-999: error", "SEC-007: loud"])
def test_bad_policy_is_rejected(tmp_path, text):
    policy = tmp_path / "policy.anchor"
    policy.write_text(f"rules:\n  {text}\n")
    with pytest.raises(ValueError):
        apply_policy(load_rules(), policy)