"""`deactivate()` must restore patched SDK attributes, not just clear a flag."""

import anchor.runtime as rt
from anchor.runtime.interceptors import framework


def test_record_target_captures_the_current_attribute():
    framework._original_patches.clear()

    import json

    framework._record_target("json", "dumps")
    owner, attribute, original = framework._original_patches[-1]

    assert owner is json
    assert attribute == "dumps"
    assert original is json.dumps
    framework._original_patches.clear()


def test_deactivate_restores_captured_sdk_attributes(monkeypatch):
    rt.deactivate()  # importing anchor.runtime auto-activates

    class Owner:
        pass

    owner = Owner()

    def original():
        return "original"

    owner.call = original
    framework._original_patches.append((owner, "call", original))
    owner.call = lambda: "patched"
    framework._active_patches.append("fake")

    monkeypatch.setattr(rt, "_active", True)
    rt.deactivate()

    assert owner.call is original
    assert framework._original_patches == []
    assert framework.get_active_patches() == []
    assert rt.is_active() is False


def test_deactivate_when_inactive_is_a_noop(monkeypatch):
    rt.deactivate()
    monkeypatch.setattr(rt, "_active", False)
    framework._original_patches.clear()

    rt.deactivate()

    assert framework._original_patches == []
    assert rt.is_active() is False
