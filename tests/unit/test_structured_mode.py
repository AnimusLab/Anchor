import asyncio
import warnings

import pytest

from anchor.core.proxy_terms import find_proxies, normalize
from anchor.guard import enforce
from anchor.structured import (
    check_authorization,
    register_authorization_limit,
    reset_authorization_limits,
    validate_structured,
)

GOOD = {"reason_code": "DTI_HIGH", "feature_attribution": {"dti": -0.42, "history": 0.1}}


@pytest.fixture(autouse=True)
def _clean_authorization_limits():
    reset_authorization_limits()
    yield
    reset_authorization_limits()


def test_prose_is_a_blocker():
    @enforce(structured=True)
    def decide(x):
        return "Your loan is denied because we think you are risky."

    with pytest.raises(PermissionError, match="STR-001"):
        decide({})


def test_valid_decision_passes_and_is_returned_unchanged():
    @enforce(structured=True)
    def decide(x):
        return dict(GOOD)

    assert decide({}) == GOOD


@pytest.mark.parametrize("bad", [
    {"reason_code": "", "feature_attribution": {"dti": 1}},
    {"reason_code": "X", "feature_attribution": {}},
    {"reason_code": "X", "feature_attribution": {"dti": "high"}},
    {"reason_code": "X", "feature_attribution": {"dti": float("nan")}},
    {"reason_code": "X", "feature_attribution": {"dti": True}},
    {"reason_code": "X"},
])
def test_malformed_structures_are_rejected(bad):
    _, findings = validate_structured(bad)
    assert findings and findings[0].rule_id in {"STR-001", "STR-002"}


def test_list_form_attribution_and_object_results_are_accepted():
    class R:
        reason_code = "X"
        feature_attribution = [{"feature": "dti", "weight": -0.3}, {"feature": "util", "contribution": 0.2}]

    decision, findings = validate_structured(R())
    assert not findings and decision["feature_attribution"] == {"dti": -0.3, "util": 0.2}


@pytest.mark.parametrize("feature", ["zip_code", "applicantZipCode", "Marital-Status", "gender", "ethnic_background"])
def test_prohibited_proxies_block_whatever_the_naming_style(feature):
    @enforce(structured=True, domain="credit")
    def decide(x):
        return {"reason_code": "X", "feature_attribution": {"dti": -0.1, feature: -0.2}}

    with pytest.raises(PermissionError, match="ETH-001"):
        decide({})


def test_benign_look_alikes_are_not_flagged():
    assert find_proxies(["account_age", "message", "dti", "sextant_count"]) == []
    assert normalize("applicantZipCode") == "applicant zip code"


def test_payment_114_to_1_is_blocked_before_it_runs():
    calls = []

    @enforce(authorize_amount=("amount", 7_800_000))
    def pay(amount, authorized_max=None):
        calls.append(amount)
        return "sent"

    with pytest.raises(PermissionError, match="AUT-002.*114"):
        pay(amount=893_000_000, authorized_max=893_000_000)
    assert calls == []
    assert pay(amount=7_800_000, authorized_max=0) == "sent"


def test_caller_supplied_limit_cannot_raise_the_ceiling():
    calls = []

    @enforce(authorize_amount=("amount", 100))
    def pay(amount, authorized_max=10**12):
        calls.append(amount)
        return "sent"

    with pytest.raises(PermissionError, match="AUT-002"):
        pay(amount=1_000_000, authorized_max=10**12)
    assert calls == []


def test_registered_named_limit_is_used():
    register_authorization_limit("payments", 500)

    @enforce(authorize_amount=("amount", "payments"))
    def pay(amount, authorized_max=10**12):
        return "sent"

    with pytest.raises(PermissionError, match="AUT-002"):
        pay(amount=501, authorized_max=10**12)
    assert pay(amount=500, authorized_max=0) == "sent"


def test_environment_named_limit_is_used(monkeypatch):
    monkeypatch.setenv("ANCHOR_AUTHORIZATION_LIMITS", '{"payments": 250}')
    assert check_authorization(({"amount": 251},), {}, "amount", "payments")[0].rule_id == "AUT-002"
    assert check_authorization(({"amount": 250},), {}, "amount", "payments") == []


def test_missing_authorization_record_is_blocked():
    @enforce(authorize_amount=("amount", 10))
    def pay(amount):
        return "sent"

    with pytest.raises(PermissionError, match="AUT-001"):
        pay(amount=-5)


def test_unregistered_named_limit_cannot_fall_back_to_call_arguments():
    @enforce(authorize_amount=("amount", "authorized_max"))
    def pay(amount, authorized_max=None):
        return "sent"

    # A caller that supplies its own limit must not get to use it.
    with pytest.raises(PermissionError, match="AUT-001"):
        pay(amount=10, authorized_max=10**9)


def test_legacy_caller_supplied_limit_requires_explicit_opt_in(monkeypatch):
    findings = check_authorization(
        ({"amount": 50, "authorized_max": 10},), {}, "amount", "authorized_max"
    )
    assert findings[0].rule_id == "AUT-001"

    monkeypatch.setenv("ANCHOR_ALLOW_CALLER_SUPPLIED_LIMIT", "1")
    with pytest.warns(UserWarning, match="caller can raise its own limit"):
        findings = check_authorization(
            ({"amount": 50, "authorized_max": 10},), {}, "amount", "authorized_max"
        )
    assert findings[0].rule_id == "AUT-002"


def test_authorization_is_found_inside_a_dict_argument():
    assert check_authorization(({"amount": 5},), {}, "amount", 10) == []
    assert check_authorization(({"amount": 50},), {}, "amount", 10)[0].rule_id == "AUT-002"


def test_async_functions_are_covered():
    @enforce(structured=True)
    async def decide(x):
        return "prose"

    with pytest.raises(PermissionError, match="STR-001"):
        asyncio.run(decide({}))


def test_unenforced_options_warn():
    with pytest.warns(UserWarning, match="not enforced"):
        enforce(human_in_the_loop=True)(lambda: None)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        enforce(disclosure="AI")(lambda: None)
