"""Event-driven tool execution and circuit-control regressions."""

import base64
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from governance_substrate.substrate import Substrate


class BlockingTool:
    external_transfer = False

    def __init__(self):
        self.identity = {"executor": "blocking-regression"}
        self.entered = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def validate(self, arguments):
        pass

    def execute(self, arguments):
        self.calls += 1
        self.entered.set()
        if not self.release.wait(15):
            raise RuntimeError("test did not release adapter")
        return {"observed_effect": "completed"}


def boundary(tmp_path, adapter):
    actor = {"network": {"allowed": False},
             "filesystem": {"read": False, "write": False},
             "tools": {"blocking": True},
             "persistence": {"session": True, "cross_session": False}}
    substrate = Substrate(tmp_path / "tools.db", {
        "actors": {"agent": actor}, "tokens": {"actor-token": "agent"},
        "operator_token": "operator", "circuit_operator_token": "control"},
        tool_adapters={"blocking": adapter})
    session = substrate.create_session("agent")["session_token"]
    return substrate, session


def action():
    return {"kind": "tool.invoke", "tool": "blocking", "arguments": {},
            "call_id": "tool-shutdown-regression"}


@pytest.mark.parametrize("scope,target", [("global", "*"), ("actor", "agent"),
                                         ("capability", "tool")])
def test_stop_returns_while_adapter_is_blocked_and_rejects_late_success(tmp_path, scope, target):
    adapter = BlockingTool()
    substrate, session = boundary(tmp_path, adapter)
    with ThreadPoolExecutor(max_workers=2) as pool:
        running = pool.submit(substrate.propose, "agent", session, action())
        try:
            assert adapter.entered.wait(5)
            stop = pool.submit(substrate.set_circuit, "control", scope, target,
                               True, "stop blocked tool")
            trip = stop.result(timeout=5)
            assert not trip["shutdown_confirmed"]
            receipt = next(row for row in substrate.audit()
                           if row["id"] == trip["receipt_event_id"])
            assert receipt["action"]["runtime_shutdown_confirmed"]
            assert len(receipt["action"]["pending_tools"]) == 1
            assert receipt["action"]["receipt"]["what"]["shutdown_confirmed"] is False
            assert substrate.propose("agent", session, action())["decision"] == "deny"
            with pytest.raises(ValueError, match="unconfirmed"):
                substrate.set_circuit("control", scope, target, False, "unsafe reset")
        finally:
            adapter.release.set()
        result = running.result(timeout=5)
    assert result["outcome"] == "unconfirmed"
    assert result["error"] == "execution_revoked"
    assert result["observed_outcome"] == "succeeded"
    assert result["tool_result"] == {"observed_effect": "completed"}
    events = substrate.audit()
    tool_result = next(row for row in events if row["id"] == result["outcome_event_id"])
    assert tool_result["decision"] == "unconfirmed"
    assert tool_result["action"]["observed_outcome"] == "succeeded"
    settled = events[-1]
    assert settled["action"]["kind"] == "circuit.shutdown"
    assert settled["action"]["settled_tools"] == receipt["action"]["pending_tools"]
    assert settled["action"]["receipt"]["what"]["shutdown_confirmed"]
    substrate.set_circuit("control", scope, target, False, "explicit reset after settlement")
    assert substrate.health()["legibility"] == 1.0 and adapter.calls == 1


def test_stop_between_admission_and_dispatch_never_calls_adapter(tmp_path, monkeypatch):
    adapter = BlockingTool()
    substrate, session = boundary(tmp_path, adapter)
    execute = substrate._execute_tool

    def stop_then_dispatch(call):
        assert not substrate.set_circuit("control", "global", "*", True,
                                         "stop before dispatch")["shutdown_confirmed"]
        return execute(call)

    monkeypatch.setattr(substrate, "_execute_tool", stop_then_dispatch)
    result = substrate.propose("agent", session, action())
    assert result["outcome"] == "failed" and result["error"] == "capability_unavailable"
    assert adapter.calls == 0
    assert substrate.audit()[-1]["action"]["receipt"]["what"]["shutdown_confirmed"]


def test_authorization_only_does_not_create_an_inflight_execution(tmp_path):
    adapter = BlockingTool()
    substrate, session = boundary(tmp_path, adapter)
    grant = substrate.propose("agent", session, action(), authorize_only=True)
    assert grant["execution_token"] and adapter.calls == 0
    assert substrate.set_circuit("control", "global", "*", True,
                                 "stop prepared grant")["shutdown_confirmed"]


def test_unrelated_stop_does_not_revoke_running_tool(tmp_path):
    adapter = BlockingTool()
    substrate, session = boundary(tmp_path, adapter)
    with ThreadPoolExecutor(max_workers=1) as pool:
        running = pool.submit(substrate.propose, "agent", session, action())
        try:
            assert adapter.entered.wait(5)
            assert substrate.set_circuit("control", "capability", "state", True,
                                         "unrelated stop")["shutdown_confirmed"]
        finally:
            adapter.release.set()
        assert running.result(timeout=5)["outcome"] == "succeeded"


def test_tool_settlement_cannot_hide_unconfirmed_worker_shutdown(tmp_path):
    adapter = BlockingTool()
    substrate, session = boundary(tmp_path, adapter)
    source = substrate.import_object("public", "text/plain",
                                    base64.b64encode(b"input").decode(),
                                    ["agent"], "regression")
    prepared = substrate.propose("agent", session, {
        "kind": "generation.prepare", "input_ids": [source["object_id"]]})
    assert prepared["decision"] == "allow"
    with ThreadPoolExecutor(max_workers=2) as pool:
        running = pool.submit(substrate.propose, "agent", session, action())
        try:
            assert adapter.entered.wait(5)
            trip = pool.submit(substrate.set_circuit, "control", "global", "*",
                               True, "unwired worker").result(timeout=5)
            assert not trip["shutdown_confirmed"]
        finally:
            adapter.release.set()
        assert running.result(timeout=5)["outcome"] == "unconfirmed"
    with pytest.raises(ValueError, match="unconfirmed"):
        substrate.set_circuit("control", "global", "*", False, "unsafe reset")
    assert substrate.audit()[-1]["action"]["kind"] == "tool.result"


def test_unknown_adapter_exception_does_not_claim_no_effect(tmp_path):
    class AmbiguousTool(BlockingTool):
        def execute(self, arguments):
            self.calls += 1
            raise OSError("do not expose adapter internals or credentials")

    adapter = AmbiguousTool()
    substrate, session = boundary(tmp_path, adapter)
    result = substrate.propose("agent", session, action())
    assert result["outcome"] == "unconfirmed" and result["error"] == "OSError"
    assert "internals" not in str(result) and "credentials" not in str(substrate.audit())
    assert adapter.calls == 1 and substrate.health()["legibility"] == 1.0


def test_multiple_calls_must_all_settle_before_reset(tmp_path):
    first, second = BlockingTool(), BlockingTool()

    class TwoCalls(BlockingTool):
        def execute(self, arguments):
            return (first if arguments["slot"] == 1 else second).execute(arguments)

    substrate, session = boundary(tmp_path, TwoCalls())
    with ThreadPoolExecutor(max_workers=3) as pool:
        calls = [pool.submit(substrate.propose, "agent", session,
                             {**action(), "arguments": {"slot": slot}}) for slot in (1, 2)]
        try:
            assert first.entered.wait(5) and second.entered.wait(5)
            trip = pool.submit(substrate.set_circuit, "control", "global", "*",
                               True, "stop both").result(timeout=5)
            assert not trip["shutdown_confirmed"]
            first.release.set()
            assert calls[0].result(timeout=5)["outcome"] == "unconfirmed"
            with pytest.raises(ValueError, match="unconfirmed"):
                substrate.set_circuit("control", "global", "*", False, "too early")
        finally:
            first.release.set()
            second.release.set()
        assert calls[1].result(timeout=5)["outcome"] == "unconfirmed"
    substrate.set_circuit("control", "global", "*", False, "both settled")
    assert substrate.health()["legibility"] == 1.0


def test_result_audit_failure_cannot_confirm_shutdown(tmp_path, monkeypatch):
    adapter = BlockingTool()
    adapter.release.set()
    substrate, session = boundary(tmp_path, adapter)
    append = substrate._append

    def fail_result(db, actor, event, *args, **kwargs):
        if event["kind"] == "tool.result":
            raise OSError("synthetic audit failure")
        return append(db, actor, event, *args, **kwargs)

    monkeypatch.setattr(substrate, "_append", fail_result)
    with pytest.raises(OSError, match="synthetic audit failure"):
        substrate.propose("agent", session, action())
    assert adapter.calls == 1
    trip = substrate.set_circuit("control", "global", "*", True, "failed audit")
    assert not trip["shutdown_confirmed"]
    with pytest.raises(ValueError, match="unconfirmed"):
        substrate.set_circuit("control", "global", "*", False, "unsafe reset")


def test_failed_trip_does_not_revoke_a_running_tool(tmp_path, monkeypatch):
    adapter = BlockingTool()
    substrate, session = boundary(tmp_path, adapter)
    append = substrate._append

    def fail_trip(db, actor, event, *args, **kwargs):
        if event["kind"] == "circuit.trigger":
            raise OSError("synthetic trip failure")
        return append(db, actor, event, *args, **kwargs)

    monkeypatch.setattr(substrate, "_append", fail_trip)
    with ThreadPoolExecutor(max_workers=2) as pool:
        running = pool.submit(substrate.propose, "agent", session, action())
        try:
            assert adapter.entered.wait(5)
            failed = pool.submit(substrate.set_circuit, "control", "global", "*",
                                 True, "failed trip")
            with pytest.raises(OSError, match="synthetic trip failure"):
                failed.result(timeout=5)
        finally:
            adapter.release.set()
        assert running.result(timeout=5)["outcome"] == "succeeded"
    assert substrate.health()["legibility"] == 1.0


def test_session_replacement_during_execution_rejects_late_success(tmp_path):
    adapter = BlockingTool()
    substrate, session = boundary(tmp_path, adapter)
    with ThreadPoolExecutor(max_workers=2) as pool:
        running = pool.submit(substrate.propose, "agent", session, action())
        try:
            assert adapter.entered.wait(5)
            replacement = pool.submit(substrate.create_session, "agent").result(timeout=5)
            assert replacement["decision"] == "allow"
        finally:
            adapter.release.set()
        result = running.result(timeout=5)
    assert result["outcome"] == "unconfirmed" and result["error"] == "execution_revoked"
    assert result["observed_outcome"] == "succeeded"
    assert substrate.health()["legibility"] == 1.0


def test_changed_data_authority_before_dispatch_blocks_external_tool(tmp_path, monkeypatch):
    class ExternalTool(BlockingTool):
        external_transfer = True

    adapter = ExternalTool()
    adapter.release.set()
    substrate, session = boundary(tmp_path, adapter)
    execute = substrate._execute_tool

    def add_sensitive_access_then_dispatch(call):
        substrate.import_object("private", "text/plain",
                                base64.b64encode(b"private input").decode(),
                                ["agent"], "permission change")
        return execute(call)

    monkeypatch.setattr(substrate, "_execute_tool", add_sensitive_access_then_dispatch)
    result = substrate.propose("agent", session, action())
    assert result["outcome"] == "failed" and result["error"] == "capability_unavailable"
    assert adapter.calls == 0 and substrate.health()["legibility"] == 1.0
