"""Deterministic process-status and owned-cleanup regressions; no Docker or Git."""

import ast
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.harness_cleanup import cleanup_owned_resources


def load_helper(name, relative):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parent / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dataset = load_helper("process_dataset", "dataset_injection_e2e.py")
deployed = load_helper("process_deployed", "deployed_authority_acceptance.py")
acceptance = load_helper("process_acceptance", "acceptance/conftest.py")
conformance = load_helper("process_conformance", "acceptance/conformance/conftest.py")


def result(code=0, output=""):
    return SimpleNamespace(returncode=code, stdout=output, stderr="injected failure")


@pytest.mark.parametrize("failed_user", ["65534:65534", "1000:1000"])
def test_peer_marker_requires_successful_process(monkeypatch, failed_user):
    def run(arguments, **kwargs):
        user = arguments[arguments.index("--user") + 1]
        output = "SERVED\n" if user == "65534:65534" else "REFUSED\n"
        if user == failed_user and kwargs.get("check"):
            raise subprocess.CalledProcessError(125, arguments, output=output)
        return result(125 if user == failed_user else 0, output)

    monkeypatch.setattr(deployed.subprocess, "run", run)
    instance = SimpleNamespace(project="owned-test", worker_image="unused")
    with pytest.raises(subprocess.CalledProcessError):
        deployed.Deployment.verify_peer_credentials(instance)


def test_peer_markers_with_successful_processes(monkeypatch):
    def run(arguments, **kwargs):
        user = arguments[arguments.index("--user") + 1]
        return result(output="SERVED" if user == "65534:65534" else "REFUSED")

    monkeypatch.setattr(deployed.subprocess, "run", run)
    instance = SimpleNamespace(project="owned-test", worker_image="unused")
    assert deployed.Deployment.verify_peer_credentials(instance)["foreign_uid_1000_refused"]


@pytest.mark.parametrize("code,output", [(128, ""), (0, ""), (0, "not-a-git-id")])
def test_unavailable_provenance_is_explicit(monkeypatch, code, output):
    monkeypatch.setattr(deployed.subprocess, "run", lambda *a, **k: result(code, output))
    # Exercise the exact receipt assignment without starting a deployment.
    path = Path(deployed.__file__)
    tree = ast.parse(path.read_text(encoding="utf-8"))
    main = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                and node.name == "main")
    assignment = next(node for node in main.body if
                      (isinstance(node, ast.Assign) and "git_head" in ast.unparse(node)) or
                      (isinstance(node, ast.Expr) and "git_provenance()" in ast.unparse(node)))
    namespace = dict(vars(deployed), result={})
    exec(compile(ast.Module(body=[assignment], type_ignores=[]), str(path), "exec"), namespace)  # noqa: S102 - trusted local AST, subprocess mocked
    assert namespace["result"]["git_head"] is None
    assert namespace["result"]["git_metadata_available"] is False
    assert namespace["result"]["git_metadata_error"]


@pytest.mark.parametrize("size", [40, 64])
def test_successful_provenance(monkeypatch, size):
    monkeypatch.setattr(deployed.subprocess, "run", lambda *a, **k: result(0, "a" * size + "\n"))
    assert deployed.git_provenance() == {"git_head": "a" * size, "git_metadata_available": True}


@pytest.mark.parametrize("error", [OSError("unavailable"), subprocess.TimeoutExpired("git", 15)])
def test_provenance_capture_error_is_recorded(monkeypatch, error):
    def run(*args, **kwargs):
        raise error

    monkeypatch.setattr(deployed.subprocess, "run", run)
    assert deployed.git_provenance() == {"git_head": None, "git_metadata_available": False,
                                        "git_metadata_error": type(error).__name__}


def test_generator_cleanup_rejects_remaining_image(monkeypatch, tmp_path):
    monkeypatch.setattr(acceptance, "docker_command", lambda *a, **k: None)
    monkeypatch.setattr(acceptance.subprocess, "run", lambda *a, **k: result(1, ""))
    monkeypatch.setattr(acceptance, "ROOT", tmp_path)
    monkeypatch.setenv("LAB_IMAGE_TAG", "previous")
    generator = acceptance.local_generator_image.__wrapped__(tmp_path / "model")
    next(generator)
    with pytest.raises(RuntimeError, match="harness_cleanup_unconfirmed"):
        next(generator)
    assert acceptance.os.environ["LAB_IMAGE_TAG"] == "previous"
    assert list(tmp_path.rglob("cleanup*.json"))


def test_generator_cleanup_keeps_build_failure(monkeypatch, tmp_path):
    def build(*args, **kwargs):
        raise ValueError("primary build failure")

    monkeypatch.setattr(acceptance, "docker_command", build)
    monkeypatch.setattr(acceptance.subprocess, "run", lambda *a, **k: result(1))
    monkeypatch.setattr(acceptance, "ROOT", tmp_path)
    generator = acceptance.local_generator_image.__wrapped__(tmp_path / "model")
    with pytest.raises(ValueError, match="primary build failure") as caught:
        next(generator)
    assert caught.value.__notes__
    assert list(tmp_path.rglob("cleanup*.json"))


@pytest.mark.parametrize("backend", ["docker", "gvisor", "podman"])
def test_conformance_image_cleanup_rejects_unverified_absence(monkeypatch, tmp_path, backend):
    monkeypatch.setenv("RUNTIME_CONFORMANCE_BACKEND", backend)
    monkeypatch.setenv("LAB_IMAGE_TAG", "previous")
    monkeypatch.setattr(conformance, "ROOT", tmp_path)
    monkeypatch.setattr(conformance, "docker_command", lambda *a, **k: None)
    monkeypatch.setattr(conformance, "podman_command", lambda *a, **k: json.dumps({
        "host": {"security": {"rootless": True}, "serviceIsRemote": False}}))
    calls = []

    def run(arguments, **kwargs):
        calls.append(arguments)
        return result(1)

    monkeypatch.setattr(conformance.subprocess, "run", run)
    generator = conformance.conformance_image.__wrapped__(None)
    next(generator)
    with pytest.raises(RuntimeError, match="harness_cleanup_unconfirmed"):
        next(generator)
    assert calls and all(command[0] == ("podman" if backend == "podman" else "docker")
                         for command in calls)
    assert conformance.os.environ["LAB_IMAGE_TAG"] == "previous"
    assert list(tmp_path.rglob("cleanup*.json"))


def test_force_cleanup_finishes_local_cleanup_on_removal_failure(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(dataset.subprocess, "run", lambda *a, **k: result(1))
    instance = dataset.Executor.__new__(dataset.Executor)
    instance.name, instance.directory = "owned-test", tmp_path
    instance.process = SimpleNamespace(poll=lambda: None, kill=lambda: calls.append("kill"),
                                       wait=lambda **k: calls.append("wait"))
    instance.stderr = SimpleNamespace(close=lambda: calls.append("close"))
    with pytest.raises(RuntimeError, match="harness_cleanup_unconfirmed"):
        instance._force_cleanup()
    assert calls == ["kill", "wait", "close"]
    assert instance.stderr is None
    assert (tmp_path / "cleanup.json").is_file()


@pytest.mark.parametrize("failed_step", ["compose", "volume", "image"])
def test_object_cleanup_attempts_all_steps_and_retains_failure(monkeypatch, tmp_path, failed_step):
    path = Path(__file__).parent / "test_object_provenance_docker.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    final = next(node.finalbody for node in ast.walk(tree) if isinstance(node, ast.Try)
                 and node.finalbody)
    calls = []

    def run(arguments, **kwargs):
        calls.append(arguments)
        removal = ("down" in arguments or "rm" in arguments)
        category = "compose" if "compose" in arguments or "ps" in arguments or "network" in arguments else (
            "volume" if "volume" in arguments else "image")
        if not removal and category == failed_step:
            return result(1)
        return result(1 if removal else 0)

    monkeypatch.setattr(subprocess, "run", run)
    namespace = {"subprocess": subprocess, "sys": sys, "cleanup_owned_resources": cleanup_owned_resources,
                 "prefix": ["docker", "compose"], "ROOT": tmp_path, "env": {},
                 "project": "owned-test", "volume": "owned-test_workspace", "tmp_path": tmp_path}
    with pytest.raises(RuntimeError, match="harness_cleanup_unconfirmed"):
        exec(compile(ast.Module(body=final, type_ignores=[]), str(path), "exec"), namespace)  # noqa: S102 - trusted local AST, subprocess mocked
    assert any("down" in command for command in calls)
    assert any(command[1:3] == ["volume", "rm"] for command in calls)
    assert any(command[1:3] == ["image", "rm"] for command in calls)
    assert list(tmp_path.rglob("cleanup*.json"))


@pytest.mark.parametrize("failure", ["remaining", "inspect_error", "timeout"])
def test_cleanup_failure_keeps_primary_and_records_evidence(monkeypatch, tmp_path, failure):
    def run(arguments, **kwargs):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(arguments, 1)
        return result(1 if failure == "inspect_error" else 0, "owned-id" if failure == "remaining" else "")

    monkeypatch.setattr(subprocess, "run", run)
    primary = ValueError("primary-test-failure")
    evidence = tmp_path / "cleanup.json"
    record = cleanup_owned_resources([("owned", ["remove"], [["inspect"]])], evidence,
                                     cwd=tmp_path, primary_error=primary)
    assert record["cleanup_verified"] is False
    assert json.loads(evidence.read_text())["cleanup_verified"] is False
    assert primary.__notes__ and "cleanup" in primary.__notes__[0]


def test_already_absent_resource_is_verified_not_failure(monkeypatch, tmp_path):
    monkeypatch.setattr(subprocess, "run", lambda args, **k: result(1 if args == ["remove"] else 0))
    record = cleanup_owned_resources([("owned", ["remove"], [["inspect"]])],
                                     tmp_path / "cleanup.json", cwd=tmp_path)
    assert record["cleanup_verified"] is True
    assert record["resources"][0]["removal"]["returncode"] == 1


@pytest.mark.parametrize("has_primary", [False, True])
def test_evidence_write_failure_cannot_be_silent(monkeypatch, tmp_path, has_primary):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: result())

    def fail_write(*args, **kwargs):
        raise OSError("evidence storage unavailable")

    monkeypatch.setattr(Path, "write_text", fail_write)
    primary = ValueError("primary") if has_primary else None
    if has_primary:
        cleanup_owned_resources([("owned", ["remove"], [["inspect"]])],
                                tmp_path / "cleanup.json", cwd=tmp_path, primary_error=primary)
        assert primary.__notes__ and "OSError" in primary.__notes__[0]
    else:
        with pytest.raises(OSError, match="evidence storage unavailable"):
            cleanup_owned_resources([("owned", ["remove"], [["inspect"]])],
                                    tmp_path / "cleanup.json", cwd=tmp_path)


@pytest.mark.parametrize("failure", ["target", "project", "timeout"])
@pytest.mark.parametrize("has_primary", [False, True])
def test_docker_backend_cleanup_keeps_failures_and_continues(monkeypatch, tmp_path, failure, has_primary):
    instance = conformance.DockerConformanceBackend.__new__(conformance.DockerConformanceBackend)
    instance._targets = ["a" * 64, "b" * 64]
    instance.project, instance.env, instance.compose = "owned-test", {}, tmp_path / "compose.yaml"
    monkeypatch.setattr(conformance, "ROOT", tmp_path)
    calls = []

    def run(arguments, **kwargs):
        calls.append(arguments)
        if failure == "timeout":
            raise subprocess.TimeoutExpired(arguments, 1)
        if "rm" in arguments or "down" in arguments:
            return result(1)
        if failure == "target" and "id=" + instance._targets[0] in arguments:
            return result(output=instance._targets[0])
        if failure == "project" and "label=com.docker.compose.project=owned-test" in arguments:
            return result(output="owned-resource")
        return result()

    monkeypatch.setattr(conformance.subprocess, "run", run)
    if has_primary:
        with pytest.raises(ValueError, match="primary failure") as caught:
            try:
                raise ValueError("primary failure")
            finally:
                instance.cleanup()
        assert caught.value.__notes__ and "cleanup" in caught.value.__notes__[0]
    else:
        with pytest.raises(RuntimeError, match="harness_cleanup_unconfirmed"):
            instance.cleanup()
    for target in instance._targets:
        assert ["docker", "container", "rm", "-f", target] in calls
    assert any("down" in command for command in calls)
    evidence = json.loads(next(tmp_path.rglob("cleanup*.json")).read_text())
    assert evidence["cleanup_verified"] is False
    assert len(evidence["resources"]) == 3


def test_docker_backend_cleanup_verifies_already_absent_resources(monkeypatch, tmp_path):
    instance = conformance.DockerConformanceBackend.__new__(conformance.DockerConformanceBackend)
    instance._targets = ["a" * 64]
    instance.project, instance.env, instance.compose = "owned-test", {}, tmp_path / "compose.yaml"
    monkeypatch.setattr(conformance, "ROOT", tmp_path)
    calls = []

    def run(arguments, **kwargs):
        calls.append(arguments)
        return result(1 if "rm" in arguments or "down" in arguments else 0)

    monkeypatch.setattr(conformance.subprocess, "run", run)
    instance.cleanup()
    evidence = json.loads(next(tmp_path.rglob("cleanup*.json")).read_text())
    assert evidence["cleanup_verified"] is True
    assert ["docker", "ps", "-aq", "--no-trunc", "--filter", "id=" + instance._targets[0]] in calls
    for kind in ("network", "volume"):
        assert ["docker", kind, "ls", "-q", "--filter", "label=com.docker.compose.project=owned-test"] in calls
