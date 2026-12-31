"""Cross-instance external execution accounting against real local effects."""

import copy
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import ClassVar

import governance_substrate.substrate as module
import pytest

from tests.test_external_execution_consistency import boundary, receiver, registry

KINDS = ("network.request", "object.publish", "tool.invoke")


class BlockingTool:
    external_transfer = False
    identity: ClassVar[dict[str, str]] = {"executor": "cross-instance-blocking-test"}

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()
        self.effects = []

    def validate(self, arguments):
        assert arguments == {}

    def execute(self, arguments):
        self.entered.set()
        assert self.release.wait(10), "test did not release the tool"
        self.effects.append("completed")
        return {"observed_effect": "completed"}


class EmptyRuntime:
    def reconcile(self):
        return ()

    def stop(self, generation_ids):
        assert not generation_ids
        return ()


def tool_boundary(tmp_path):
    tool = BlockingTool()
    config = registry()
    config["actors"]["agent"]["tools"] = {"blocking": True}
    adapters = {"blocking": tool}
    substrate = module.Substrate(tmp_path / "boundary.db", config, tool_adapters=adapters)
    session = substrate.create_session("agent")["session_token"]
    action = {"kind": "tool.invoke", "tool": "blocking", "call_id": "cross-instance",
              "arguments": {}}
    return substrate, session, action, tool


def reopen(substrate, *, runtime=None):
    config = {"actors": copy.deepcopy(substrate.actors), "tokens": dict(substrate.tokens),
              "operator_token": substrate.operator_token,
              "circuit_operator_token": substrate.circuit_operator_token}
    return module.Substrate(substrate.db_path, config,
                            tool_adapters=dict(substrate.tool_adapters), runtime_supervisor=runtime)


def state(substrate, scope="global", target="*"):
    with substrate._db() as db:
        row = db.execute("SELECT active,shutdown_confirmed FROM circuit_stops "
                         "WHERE scope=? AND target=?", (scope, target)).fetchone()
        return tuple(row) if row is not None else None


def assert_pending_stop(operator, scope, target):
    trip = operator.set_circuit("circuit", scope, target, True, "cross-instance stop")
    assert trip["shutdown_confirmed"] is False
    assert state(operator, scope, target) == (1, 0)
    with pytest.raises(ValueError, match="unconfirmed|pending|settled"):
        operator.set_circuit("circuit", scope, target, False, "premature reset")
    return trip


def assert_settled(operator, scope, target):
    assert state(operator, scope, target) == (1, 1)
    events = operator.audit()
    receipt = next(event for event in reversed(events)
                   if event["action"].get("kind") == "circuit.shutdown")
    assert receipt["action"]["receipt"]["what"]["shutdown_confirmed"] is True
    operator.set_circuit("circuit", scope, target, False, "explicit reset after settlement")
    assert state(operator, scope, target) == (0, 1)
    assert operator.health()["legibility"] == 1.0


@pytest.mark.parametrize("kind", ["network.request", "object.publish"])
@pytest.mark.parametrize("scope,target", [("global", "*"), ("actor", "agent"),
                                          ("capability", "network")])
def test_cross_instance_stop_waits_for_actual_http_effect(tmp_path, kind, scope, target):
    with receiver() as (origin, entered, release, effects):
        substrate, session, action = boundary(tmp_path, origin, kind)
        operator = reopen(substrate)
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(substrate.propose, "agent", session, action)
            try:
                assert entered.wait(5)
                assert_pending_stop(operator, scope, target)
                assert effects == []
            finally:
                release.set()
            result = running.result(timeout=5)
        assert len(effects) == 1
        assert result["outcome"] == "unconfirmed"
        assert result["error"] == "execution_revoked"
        assert result["observed_outcome"] == "succeeded"
        assert "response" not in result
        assert_settled(operator, scope, target)


@pytest.mark.parametrize("scope,target", [("global", "*"), ("actor", "agent"),
                                          ("capability", "tool")])
def test_cross_instance_stop_waits_for_blocking_tool(tmp_path, scope, target):
    substrate, session, action, tool = tool_boundary(tmp_path)
    operator = reopen(substrate)
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(substrate.propose, "agent", session, action)
        try:
            assert tool.entered.wait(5)
            assert_pending_stop(operator, scope, target)
            assert tool.effects == []
        finally:
            tool.release.set()
        result = running.result(timeout=5)
    assert tool.effects == ["completed"]
    assert result["outcome"] == "unconfirmed"
    assert result["error"] == "execution_revoked"
    assert result["observed_outcome"] == "succeeded"
    assert_settled(operator, scope, target)


def strip_admission_marker(monkeypatch, substrate):
    append = substrate._append

    def historical_append(db, actor, action, policy, *args, **kwargs):
        if action.get("kind") in KINDS:
            policy = {key: value for key, value in policy.items()
                      if key != "external_execution_pending"}
        return append(db, actor, action, policy, *args, **kwargs)

    monkeypatch.setattr(substrate, "_append", historical_append)


def assert_legacy_predecessor(substrate, kind, predecessor):
    events = substrate.audit()
    index = next(index for index, event in enumerate(events)
                 if event["action"].get("kind") == kind)
    admitted = events[index]
    assert admitted["decision"] == "allow"
    assert "external_execution_pending" not in admitted["policy"]
    assert events[index - 1]["action"]["kind"] == predecessor
    assert events[index - 1]["actor"] == admitted["actor"]
    assert events[index - 1]["decision"] == "allow"


@pytest.fixture(params=KINDS)
def external_call(tmp_path, request):
    kind = request.param
    with receiver() as (origin, entered, release, effects):
        if kind == "tool.invoke":
            substrate, session, action, tool = tool_boundary(tmp_path)
            yield substrate, session, action, tool.entered, tool.release, tool.effects
        else:
            substrate, session, action = boundary(tmp_path, origin, kind)
            yield substrate, session, action, entered, release, effects


@pytest.mark.parametrize("historical", [False, True])
def test_authorization_without_execution_is_not_pending(external_call, monkeypatch, historical):
    substrate, session, action, _entered, release, effects = external_call
    if historical:
        strip_admission_marker(monkeypatch, substrate)
    authorization = substrate.propose("agent", session, action, authorize_only=True)
    assert authorization["decision"] == "allow" and authorization["execution_token"]
    assert effects == []
    if historical:
        assert_legacy_predecessor(substrate, action["kind"], "execution.grant.issue")
    operator = reopen(substrate)
    trip = operator.set_circuit("circuit", "global", "*", True, "stop unused authorization")
    assert trip["shutdown_confirmed"] is True
    assert state(operator) == (1, 1)
    operator.set_circuit("circuit", "global", "*", False, "no external effect is pending")
    assert effects == [] and operator.health()["legibility"] == 1.0
    release.set()


def test_historical_unmarked_execution_is_pending(external_call, monkeypatch):
    substrate, session, action, entered, release, effects = external_call
    strip_admission_marker(monkeypatch, substrate)
    operator = reopen(substrate)
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(substrate.propose, "agent", session, action)
        try:
            assert entered.wait(5)
            assert_legacy_predecessor(substrate, action["kind"], "execution.grant.use")
            assert_pending_stop(operator, "global", "*")
            assert effects == []
        finally:
            release.set()
        assert running.result(timeout=5)["outcome"] == "unconfirmed"
    assert len(effects) == 1
    assert_settled(operator, "global", "*")


def test_startup_reconcile_cannot_confirm_pending_external_call(external_call):
    substrate, session, action, entered, release, effects = external_call
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(substrate.propose, "agent", session, action)
        try:
            assert entered.wait(5)
            assert_pending_stop(substrate, "global", "*")
            restarted = reopen(substrate, runtime=EmptyRuntime())
            assert state(restarted) == (1, 0)
            with pytest.raises(ValueError, match="unconfirmed|pending|settled"):
                restarted.set_circuit("circuit", "global", "*", False, "startup must not clear pending")
            with pytest.raises(ValueError, match="settled|confirmed global stop"):
                restarted.rotate_credentials("operator", {
                    "tokens": {"actor-new": "agent"}, "operator_token": "operator-new",
                    "circuit_operator_token": "circuit-new", "audit_reader_token": None},
                    "rotation must wait for external settlement")
            assert effects == []
        finally:
            release.set()
        assert running.result(timeout=5)["outcome"] == "unconfirmed"
    assert len(effects) == 1
    assert_settled(restarted, "global", "*")


def test_outcome_audit_failure_keeps_execution_pending(external_call, monkeypatch):
    substrate, session, action, entered, release, effects = external_call
    operator = reopen(substrate)
    append = substrate._append

    def fail_outcome(db, actor, event, *args, **kwargs):
        if event.get("kind") in ("network.result", "object.publish.result", "tool.result"):
            raise OSError("injected outcome audit failure")
        return append(db, actor, event, *args, **kwargs)

    monkeypatch.setattr(substrate, "_append", fail_outcome)
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(substrate.propose, "agent", session, action)
        try:
            assert entered.wait(5)
        finally:
            release.set()
        with pytest.raises(OSError, match="injected outcome audit failure"):
            running.result(timeout=5)
    assert len(effects) == 1
    events = operator.audit()
    admission = next(event for event in events if event["action"].get("kind") == action["kind"])
    assert not any(event["action"].get("request_event_id") == admission["id"] for event in events)
    assert_pending_stop(operator, "global", "*")
    restarted = reopen(substrate, runtime=EmptyRuntime())
    assert state(restarted) == (1, 0)
    with pytest.raises(ValueError, match="unconfirmed|pending|settled"):
        restarted.set_circuit("circuit", "global", "*", False, "missing audit outcome")
    assert restarted.health()["legibility"] == 1.0


def test_unrelated_scope_does_not_wait_for_external_call(external_call):
    substrate, session, action, entered, release, effects = external_call
    operator = reopen(substrate)
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(substrate.propose, "agent", session, action)
        try:
            assert entered.wait(5)
            trip = operator.set_circuit("circuit", "capability", "state", True, "unrelated capability")
            assert trip["shutdown_confirmed"] is True
            assert effects == []
        finally:
            release.set()
        assert running.result(timeout=5)["outcome"] == "succeeded"
    assert len(effects) == 1 and operator.health()["legibility"] == 1.0
