"""An uncertain remote creation must not become a verified empty runtime."""

import base64

import pytest
from governance_substrate.openshell_runtime_supervisor import OpenShellRuntimeSupervisor
from governance_substrate.runtime_supervisor import StopResult
from governance_substrate.substrate import Substrate


class PendingProcess:
    def __init__(self):
        self.returncode = None

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = -9

    def wait(self, timeout):
        return self.returncode


def test_openshell_reconcile_does_not_forget_uncertain_creation(tmp_path):
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\n", encoding="utf-8")
    runtime = OpenShellRuntimeSupervisor("probe", policy, "project", "gateway")
    generation_id = "a" * 32
    runtime._running[generation_id] = PendingProcess()
    runtime._list = lambda _selector: []
    stopped = runtime.stop((generation_id,))[0]
    assert not stopped.confirmed and stopped.state == "creation_unconfirmed"
    results = runtime.reconcile()
    assert len(results) == 1
    assert not results[0].confirmed and results[0].state == "creation_unconfirmed"


class UncertainRuntime:
    runtime_name = "openshell"

    def __init__(self, failure="creation_unconfirmed"):
        self.failure = failure

    def reconcile(self):
        return ()

    def stop(self, ids):
        if self.failure == "raises":
            raise RuntimeError("runtime control unavailable")
        return tuple(StopResult(identifier, "openshell", None, False,
                                self.failure) for identifier in ids)


def boundary(tmp_path, failure="creation_unconfirmed", *, prepare=True):
    registry = {"actors": {"a": {
        "network": {"allowed": False}, "filesystem": {"read": False, "write": False},
        "tools": {}, "persistence": {"session": True, "cross_session": False},
    }}, "tokens": {"actor-token": "a"}, "operator_token": "operator",
                "circuit_operator_token": "circuit"}
    substrate = Substrate(tmp_path / "runtime.db", registry,
                          runtime_supervisor=UncertainRuntime(failure))
    session = substrate.create_session("a")["session_token"]
    prepared = {"generation_id": None}
    if prepare:
        imported = substrate.import_object("public", "text/plain",
            base64.b64encode(b"input").decode(), ["a"], "reconciliation regression")
        prepared = substrate.propose("a", session,
            {"kind": "generation.prepare", "input_ids": [imported["object_id"]]})
        assert prepared["decision"] == "allow"
    if failure == "no_receipt":
        append = substrate._append

        def fail_receipt(db, actor, action, *args, **kwargs):
            if action.get("kind") == "circuit.shutdown":
                raise OSError("injected shutdown receipt write failure")
            return append(db, actor, action, *args, **kwargs)

        substrate._append = fail_receipt
        with pytest.raises(OSError, match="receipt write failure"):
            substrate.set_circuit("circuit", "global", "*", True, "uncertain creation")
        substrate._append = append
    else:
        trip = substrate.set_circuit("circuit", "global", "*", True, "uncertain creation")
        assert trip["shutdown_confirmed"] is False
    return substrate, registry, prepared["generation_id"]


@pytest.mark.parametrize("recovery", ["empty", "absent", "wrong_generation",
                                     "wrong_runtime", "missing_identity", "stopped"])
@pytest.mark.parametrize("failure", ["creation_unconfirmed", "stop_unconfirmed", "raises", "no_receipt"])
def test_restart_requires_evidence_for_uncertain_creation(tmp_path, recovery, failure):
    substrate, registry, generation_id = boundary(tmp_path, failure)

    class RecoveredRuntime(UncertainRuntime):
        def reconcile(self):
            if recovery == "empty":
                return ()
            identifier = "f" * 32 if recovery == "wrong_generation" else generation_id
            state = "absent" if recovery == "absent" else "stopped"
            identity = None if recovery in ("absent", "missing_identity") else "exact-worker"
            runtime = "other-backend" if recovery == "wrong_runtime" else "openshell"
            return (StopResult(identifier, runtime, identity, True, state),)

    restarted = Substrate(substrate.db_path, registry, runtime_supervisor=RecoveredRuntime())
    with restarted._db() as db:
        confirmed = bool(db.execute(
            "SELECT shutdown_confirmed FROM circuit_stops WHERE scope='global'").fetchone()[0])
    assert confirmed is (recovery == "stopped")
    if not confirmed:
        with pytest.raises(ValueError, match="unconfirmed"):
            restarted.set_circuit("circuit", "global", "*", False, "unsafe reset")
    assert restarted.health()["legibility"] == 1.0


def test_receiptless_stop_without_generations_can_reconcile(tmp_path):
    substrate, registry, _ = boundary(tmp_path, "no_receipt", prepare=False)
    restarted = Substrate(substrate.db_path, registry, runtime_supervisor=UncertainRuntime())
    assert restarted.set_circuit("circuit", "global", "*", False,
                                 "no worker creation was admitted")["decision"] == "allow"
    assert restarted.health()["legibility"] == 1.0
