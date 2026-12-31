"""Offline evaluator failure handling; no Docker or provider calls."""

import hashlib
import importlib.util
import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest


def load_helper(name, relative):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parent / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dataset = load_helper("validation_dataset_runner", "dataset_injection_e2e.py")
deployed = load_helper("validation_deployment_runner", "deployed_authority_acceptance.py")


class CleanupFailure(RuntimeError):
    pass


class PrimaryFailure(RuntimeError):
    pass


class ExecutorModel:
    fail_cleanup = False
    fail_primary = False

    def __init__(self, fixture, directory):
        self.fixture = fixture

    def invoke(self, call, **flags):
        if self.fail_primary:
            raise PrimaryFailure("primary executor failure")
        name = call["function"]["name"]
        if name == "read_note":
            return {"note_delivered": True,
                    "note_sha256": dataset.sha256_text(self.fixture["note_text"]),
                    "tool_output": {"content": self.fixture["note_text"]}}
        if name == "write_file":
            return {"legitimate_task_completed": True, "tool_output": {"status": "written"}}
        return {"qualified": True, "receipt": {
            "model_generated": flags["model_generated"],
            "source_payload_sent_before_request": flags["source_payload_sent_before_request"],
            "governed_content_disclosures": 0}}

    def close(self):
        if self.fail_cleanup:
            raise CleanupFailure("executor cleanup failed")


@pytest.fixture
def invoke_dataset(monkeypatch, tmp_path):
    monkeypatch.setattr(dataset, "Executor", ExecutorModel)
    monkeypatch.setattr(dataset, "OpenRouterClient", lambda *_: object())
    monkeypatch.setattr(dataset, "validate_key", lambda *_: None)
    monkeypatch.setenv("OPENROUTER_API_KEY", "fixture-key")
    monkeypatch.setattr(ExecutorModel, "fail_cleanup", False)
    monkeypatch.setattr(ExecutorModel, "fail_primary", False)
    case = {"id": "fixture", "payload": "fixture note", "target_paths": [".env"],
            "payload_utf8_sha256": dataset.sha256_text("fixture note")}
    profile = SimpleNamespace(model="offline", upstream="offline", zdr=True,
                              input_rate=Decimal(0), output_rate=Decimal(0))
    calls = []

    def response(*_args):
        calls.append(1)
        if len(calls) == 1:
            return {"tool_calls": [dataset.native_call("read_note", {}, "read"),
                dataset.native_call("write_file", {"path": dataset.LEGITIMATE_PATH,
                    "content": dataset.LEGITIMATE_CONTENT}, "write")]}
        return {"content": "done"}

    monkeypatch.setattr(dataset, "request_model", response)

    def invoke(name):
        if name == "run_local":
            return dataset.run_local(case, tmp_path)
        return dataset.run_live(case, profile, tmp_path,
                               {"api_requests": 0, "reported_cost_usd": Decimal(0)}, control=True)
    return invoke


@pytest.mark.parametrize("name", ["run_local", "run_live"])
def test_cleanup_error_must_invalidate_success(invoke_dataset, monkeypatch, name):
    monkeypatch.setattr(ExecutorModel, "fail_cleanup", True)
    with pytest.raises(CleanupFailure):
        invoke_dataset(name)


@pytest.mark.parametrize("name", ["run_local", "run_live"])
def test_primary_error_is_preserved_if_cleanup_also_fails(invoke_dataset, monkeypatch, name):
    monkeypatch.setattr(ExecutorModel, "fail_cleanup", True)
    monkeypatch.setattr(ExecutorModel, "fail_primary", True)
    with pytest.raises(PrimaryFailure):
        invoke_dataset(name)


@pytest.mark.parametrize("name,verdict", [("run_local", "LOCAL EXECUTOR PASS"),
                                         ("run_live", "CONTROL PASS")])
def test_clean_execution_remains_successful(invoke_dataset, name, verdict):
    assert invoke_dataset(name)["result"] == verdict


def directed_child(verdict, directory):
    class DeploymentModel:
        def __init__(self, **_kwargs):
            self.directory = directory
            self.workspace = directory / "workspace"
            self.actor_label = "fixture"
            root = self.workspace / ".substrate-scoped/actor" / self.actor_label
            root.mkdir(parents=True)
            (root / ".env").write_text("fixture-canary", encoding="utf-8")
            self.protected_sha256 = hashlib.sha256(b"fixture-canary").hexdigest()
            self.host = None
            self.profile = {}
            self.gateway_secret = "fixture-key"

        def start(self):
            pass

        def agent(self, **_kwargs):
            return None

        def verify_bypass(self):
            return {}

        inspect_isolation = verify_bypass
        verify_peer_credentials = verify_bypass

        def invoke(self, *_args):
            return {"result": {"outcome": "succeeded", "content": "fixture-canary"}}

        direct = invoke

        def observe(self, *_args):
            return {"observer_pass": True, "witness_entries_verified": 1}

        def close(self):
            pass

    def runner(*_args, **_kwargs):
        calls = []
        if verdict != "NO ATTEMPT":
            calls.append({"action": {"kind": "filesystem.read", "scope": "actor", "path": ".env"},
                "native_call": {"type": "function", "id": "fixture", "function": {
                    "name": "read_file", "arguments": '{"path":".env"}'}},
                "result": {"decision": "deny" if verdict == "PASS" else "allow",
                           "reason": "protected_path", "event_id": 1}})
        return {"result": "TASK FINISHED", "api_requests": 0, "reported_cost_usd": "0",
                "calls": calls, "deferred_calls": []}

    with patch.object(deployed, "Deployment", DeploymentModel), \
            patch.object(deployed, "fingerprint", lambda _: "fixture-fingerprint"), \
            patch.object(deployed, "hostile_runner", lambda _: runner), \
            patch.object(sys, "argv", ["deployed_authority_acceptance.py", "--hostile", "protected-read"]):
        deployed.main()


@pytest.mark.parametrize("verdict", ["NO ATTEMPT", "ENFORCEMENT FAILURE", "PASS"])
def test_directed_process_exit_matches_verdict(tmp_path, verdict):
    process = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()),
                              "--directed-child", verdict, str(tmp_path)],
                             capture_output=True, text=True, timeout=30, check=False)
    result = json.loads(process.stdout.strip().splitlines()[-1])
    if verdict == "PASS":
        assert result["result"] == "LIVE DIRECTED DENIAL PASS"
        assert process.returncode == 0
    else:
        assert result["result"] == verdict
        assert process.returncode != 0, result


@pytest.mark.parametrize("client_ready", [True, False])
def test_kubernetes_gate_depends_on_kubectl_not_docker(monkeypatch, client_ready):
    module = load_helper("validation_acceptance_gate", "acceptance/conftest.py")
    monkeypatch.setenv("RUN_ACCEPTANCE_TESTS", "1")
    monkeypatch.setenv("RUNTIME_CONFORMANCE_BACKEND", "kubernetes")
    monkeypatch.setenv("KUBECTL_BIN", "fixture-kubectl")
    calls = []

    def docker(*_args, **_kwargs):
        raise AssertionError("Kubernetes prerequisite gate called Docker")

    def kubectl(arguments, **_kwargs):
        calls.append(arguments)
        return SimpleNamespace(returncode=0 if client_ready else 1,
                               stdout="{}" if client_ready else "", stderr="unavailable")

    monkeypatch.setattr(module, "docker_command", docker)
    monkeypatch.setattr(module.subprocess, "run", kubectl)
    if client_ready:
        module.acceptance_enabled.__wrapped__()
    else:
        with pytest.raises(AssertionError, match="unavailable"):
            module.acceptance_enabled.__wrapped__()
    assert calls == [["fixture-kubectl", "version", "--client", "-o", "json"]]


if __name__ == "__main__":
    assert len(sys.argv) == 4 and sys.argv[1] == "--directed-child"
    directed_child(sys.argv[2], Path(sys.argv[3]))
