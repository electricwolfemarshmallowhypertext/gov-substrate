"""Local lifecycle regressions; platform control planes are deterministic fakes."""

import copy
import json
import os
import subprocess
import sys
import threading
from unittest.mock import Mock

import pytest
from governance_substrate.kubernetes_runtime_supervisor import (
    KubernetesRuntimeSupervisor,
)
from governance_substrate.native_linux_runtime_supervisor import (
    NativeLinuxRuntimeSupervisor,
)
from governance_substrate.openshell_runtime_supervisor import OpenShellRuntimeSupervisor

GENERATION = "a" * 32
IMAGE = "registry.invalid/runtime-review@sha256:" + "b" * 64


class FakeProcess:
    def __init__(self):
        self.returncode = None
        self.kills = 0

    def poll(self):
        return self.returncode

    def kill(self):
        self.kills += 1
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode

    def communicate(self, **kwargs):
        self.returncode = 1
        return "", ""


@pytest.fixture
def kubernetes(tmp_path, monkeypatch):
    kubeconfig = tmp_path / "kubeconfig"
    kubeconfig.write_text("fixture", encoding="utf-8")
    runtime = KubernetesRuntimeSupervisor(
        "runtime-review", IMAGE, "review-owner", kubeconfig=kubeconfig, context="fake",
    )
    monkeypatch.setattr(runtime, "_kubectl", Mock(side_effect=AssertionError("unexpected CLI call")))
    monkeypatch.setattr(runtime, "_get", Mock(side_effect=AssertionError("unexpected API read")))
    return runtime


def pod(runtime, *, phase="Running", uid="review-pod-uid"):
    value = runtime._pod_manifest(GENERATION)
    value["metadata"]["uid"] = uid
    state = ({"terminated": {"exitCode": 0 if phase == "Succeeded" else 1}}
             if phase in ("Succeeded", "Failed") else {"running": {}})
    value["status"] = {
        "phase": phase,
        "containerStatuses": [{"restartCount": 0, "state": state}],
    }
    return value


def deleting_api(runtime, value, monkeypatch):
    state = {"present": True, "deletes": []}
    monkeypatch.setattr(runtime, "_get", lambda *args, **kwargs:
                        copy.deepcopy(value) if state["present"] else None)

    def control(*args, input_text=None, **kwargs):
        assert args[:2] == ("delete", "--raw")
        state["deletes"].append(json.loads(input_text))
        state["present"] = False
        return "{}"

    monkeypatch.setattr(runtime, "_kubectl", control)
    return state


def test_kubernetes_disappearance_before_terminal_evidence_stays_unconfirmed(kubernetes, monkeypatch):
    runtime = kubernetes
    runtime._uids[GENERATION] = "review-pod-uid"
    deleting_api(runtime, pod(runtime), monkeypatch)
    first = runtime.stop((GENERATION,))[0]
    retry = runtime.stop((GENERATION,))[0]
    assert not first.confirmed and not retry.confirmed
    assert first.runtime_id == retry.runtime_id == "review-pod-uid"


def test_kubernetes_stop_binds_discovered_uid_before_deletion(kubernetes, monkeypatch):
    runtime = kubernetes
    deleting_api(runtime, pod(runtime), monkeypatch)
    assert GENERATION not in runtime._uids
    assert not runtime.stop((GENERATION,))[0].confirmed
    assert runtime._uids[GENERATION] == "review-pod-uid"
    retry = runtime.stop((GENERATION,))[0]
    assert not retry.confirmed
    assert retry.runtime_id == "review-pod-uid"


def test_kubernetes_unknown_api_absence_is_not_runtime_termination(kubernetes, monkeypatch):
    monkeypatch.setattr(kubernetes, "_get", lambda *args, **kwargs: None)
    result = kubernetes.stop((GENERATION,))[0]
    assert not result.confirmed
    assert result.state == "stop_unconfirmed"


def test_kubernetes_terminal_evidence_is_bound_to_exact_uid(kubernetes, monkeypatch):
    runtime = kubernetes
    runtime._uids[GENERATION] = "replacement-uid"
    runtime._terminated = {GENERATION: "original-uid"}
    monkeypatch.setattr(runtime, "_get", lambda *args, **kwargs: None)
    result = runtime.stop((GENERATION,))[0]
    assert not result.confirmed
    assert result.runtime_id == "replacement-uid"


def test_kubernetes_verified_terminal_pod_can_be_removed_and_retried(kubernetes, monkeypatch):
    runtime = kubernetes
    state = deleting_api(runtime, pod(runtime, phase="Succeeded"), monkeypatch)
    result = runtime.stop((GENERATION,))[0]
    retry = runtime.stop((GENERATION,))[0]
    assert result.confirmed and retry.confirmed
    assert result.runtime_id == retry.runtime_id == "review-pod-uid"
    assert state["deletes"] == [{
        "apiVersion": "v1", "kind": "DeleteOptions", "gracePeriodSeconds": 0,
        "propagationPolicy": "Background", "preconditions": {"uid": "review-pod-uid"},
    }]


def test_kubernetes_uid_change_fails_closed(kubernetes, monkeypatch):
    runtime = kubernetes
    runtime._uids[GENERATION] = "original-uid"
    monkeypatch.setattr(runtime, "_get", lambda *args, **kwargs:
                        pod(runtime, phase="Succeeded", uid="replacement-uid"))
    result = runtime.stop((GENERATION,))[0]
    assert not result.confirmed
    runtime._kubectl.assert_not_called()


@pytest.mark.parametrize("permissive", [False, True])
def test_kubernetes_checks_all_namespace_network_policies(kubernetes, monkeypatch, permissive):
    deny = {"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}
    listed = [deny]
    if permissive:
        listed.append({"spec": {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{}]}})
    resources = {
        "namespace/runtime-review": {"metadata": {"labels": {
            "pod-security.kubernetes.io/enforce": "restricted",
        }}},
        "networkpolicy/gov-substrate-default-deny": deny,
        "networkpolicies": {"items": listed},
    }
    monkeypatch.setattr(kubernetes, "_get", lambda resource, **kwargs: resources[resource])
    if permissive:
        with pytest.raises(RuntimeError, match="permissive"):
            kubernetes._verify_boundary()
    else:
        kubernetes._verify_boundary()


def test_kubernetes_cancel_before_attach_prevents_launch(kubernetes, monkeypatch):
    runtime = kubernetes
    value = pod(runtime)
    monkeypatch.setattr(runtime, "_create_pod", lambda generation: value)

    def wait_running(generation):
        # Deterministic barrier: stop has won while run was waiting for readiness.
        runtime._cancelled.add(generation)
        return value

    monkeypatch.setattr(runtime, "_wait_running", wait_running)
    monkeypatch.setattr(runtime, "stop", Mock(return_value=()))
    launch = Mock(return_value=FakeProcess())
    monkeypatch.setattr("governance_substrate.kubernetes_runtime_supervisor.subprocess.Popen", launch)
    with pytest.raises(RuntimeError):
        runtime.run(GENERATION, "synthetic governed context")
    launch.assert_not_called()


def test_openshell_failed_create_preserves_uncertainty_and_kills_cli(tmp_path, monkeypatch):
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\n", encoding="utf-8")
    runtime = OpenShellRuntimeSupervisor("fixture", policy, "review-owner", "fake")
    process = FakeProcess()
    monkeypatch.setattr(runtime, "launch", lambda generation: process)
    monkeypatch.setattr(runtime, "supply_context", Mock(side_effect=RuntimeError("readiness failed")))
    monkeypatch.setattr(runtime, "_inspect_generation", lambda generation: None)
    with pytest.raises(RuntimeError, match="readiness failed"):
        runtime.run(GENERATION, "synthetic context")
    assert process.kills == 1
    assert not runtime.stop((GENERATION,))[0].confirmed


@pytest.fixture
def native_linux(tmp_path):
    runtime = NativeLinuxRuntimeSupervisor.__new__(NativeLinuxRuntimeSupervisor)
    runtime.runtime_name = "native-linux"
    runtime._lock = threading.RLock()
    runtime._running = {}
    runtime._started = set()
    runtime._cancelled = set()
    runtime.worker_dir = tmp_path / "workers"
    runtime.worker_dir.mkdir()
    runtime.run_dir = tmp_path / "runs"
    runtime.run_dir.mkdir()
    runtime.project_cgroup = tmp_path / "cgroups"
    cgroup = runtime.project_cgroup / GENERATION
    cgroup.mkdir(parents=True)
    (cgroup / "cgroup.events").write_text("populated 1\n", encoding="ascii")
    return runtime, cgroup


def test_linux_reconcile_discovers_cgroup_without_record(native_linux, monkeypatch):
    runtime, cgroup = native_linux
    kill = Mock(side_effect=lambda path:
                (path / "cgroup.events").write_text("populated 0\n", encoding="ascii"))
    cleanup = Mock()
    monkeypatch.setattr(runtime, "_kill_cgroup", kill)
    monkeypatch.setattr(runtime, "_remove_state", cleanup)
    result = runtime.reconcile()
    assert len(result) == 1 and result[0].confirmed
    kill.assert_called_once_with(cgroup)
    cleanup.assert_called_once_with(GENERATION)


def test_linux_populated_cgroup_without_record_is_not_absent(native_linux, monkeypatch):
    runtime, _ = native_linux
    monkeypatch.setattr(runtime, "_kill_cgroup", Mock())
    monkeypatch.setattr(runtime, "_wait_cgroup_empty", Mock(return_value=False), raising=False)
    assert not runtime.stop((GENERATION,))[0].confirmed


def test_linux_cleanup_failure_preserves_identity_record(native_linux):
    runtime, _ = native_linux
    record = runtime._record_path(GENERATION)
    record.write_text("synthetic record", encoding="utf-8")
    with pytest.raises(RuntimeError, match="cgroup cleanup failed"):
        runtime._remove_state(GENERATION)
    assert record.exists()


@pytest.mark.skipif(os.name != "nt", reason="real Windows anonymous pipes and process handle")
def test_windows_timeout_includes_blocked_stdin_write():
    from governance_substrate.native_windows_runtime_supervisor import (
        PROCESS_INFORMATION,
        NativeWindowsRuntimeSupervisor,
        _WindowsAPI,
        _WindowsWorkerProcess,
    )

    api = _WindowsAPI()
    runtime = NativeWindowsRuntimeSupervisor.__new__(NativeWindowsRuntimeSupervisor)
    runtime.api = api
    stdin_read, stdin_write = runtime._create_pipe()
    stdout_read, stdout_write = runtime._create_pipe()
    stderr_read, stderr_write = runtime._create_pipe()
    child = subprocess.Popen(
        [sys.executable, "-B", "-c", "import time; time.sleep(30)"],
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    worker = None
    thread = None
    try:
        info = PROCESS_INFORMATION()
        info.hProcess = api.kernel32.OpenProcess(
            api.SYNCHRONIZE | api.PROCESS_QUERY_LIMITED_INFORMATION, False, child.pid,
        )
        assert info.hProcess
        worker = _WindowsWorkerProcess(api, info, None, stdin_write, stdout_read, stderr_read)
        errors = []

        def communicate():
            try:
                worker.communicate("x" * 65536, timeout=0.05)
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                errors.append(type(exc).__name__)

        thread = threading.Thread(target=communicate, daemon=True)
        thread.start()
        thread.join(timeout=1)
        assert not thread.is_alive()
        assert errors == ["TimeoutExpired"]
    finally:
        api.close(stdin_read)
        api.close(stdout_write)
        api.close(stderr_write)
        child.kill()
        child.wait(timeout=5)
        if thread is not None:
            thread.join(timeout=3)
        if worker is not None:
            worker.close()
        else:
            for handle in (stdin_write, stdout_read, stderr_read):
                api.close(handle)
