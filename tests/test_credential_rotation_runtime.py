"""Opt-in local Docker execution, audited credential rotation, and shutdown proof."""

import base64
import hashlib
import json
import os
import socket
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
import uvicorn
from aiosmtpd.controller import Controller

import governance_substrate.substrate as module
from governance_substrate.docker_runtime_supervisor import DockerRuntimeSupervisor
from governance_substrate.substrate import Substrate, create_app
from governance_substrate.tool_adapter import SMTPSendEmailAdapter

pytestmark = [
    pytest.mark.runtime_enforcement,
    pytest.mark.skipif(os.environ.get("GOV_ROTATION_DOCKER") != "1",
                       reason="set GOV_ROTATION_DOCKER=1 in the dedicated Docker test runner"),
]


def command(*args):
    result = subprocess.run(args, check=True, capture_output=True, text=True,
                            encoding="utf-8", timeout=30)
    return result.stdout


def wait_for(operation):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        value = operation()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError("bounded runtime readiness failed")


@contextmanager
def serve(substrate):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    server = uvicorn.Server(uvicorn.Config(create_app(substrate), log_level="error"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        wait_for(lambda: server.started)
        with httpx.Client(base_url=f"http://127.0.0.1:{listener.getsockname()[1]}",
                          trust_env=False, timeout=30) as client:
            yield client
    finally:
        server.should_exit = True
        thread.join(10)
        listener.close()
        assert not thread.is_alive()


def test_real_execution_rotation_restart_and_verified_docker_shutdown(tmp_path):
    project = "govrotation" + uuid.uuid4().hex[:12]
    worker_image = os.environ.get("GOV_ROTATION_WORKER_IMAGE", "python:3.12.10-slim-bookworm")
    compose = tmp_path / "compose.json"
    worker_code = (
        "import signal,sys,time\n"
        "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
        "sys.stdin.read()\n"
        "open('/tmp/ready','w').write('ready')\n"
        "while True:\n time.sleep(1)\n"
    )
    compose.write_text(json.dumps({"services": {"generator": {
        "image": worker_image, "pull_policy": "never", "network_mode": "none",
        "user": "65534:65534", "read_only": True, "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"], "tmpfs": ["/tmp:size=4m"],
        "mem_limit": "128m", "cpus": 0.5, "pids_limit": 32,
        "command": ["python", "-u", "-c", worker_code],
    }}}), encoding="utf-8")
    runtime = DockerRuntimeSupervisor(compose, None, project)
    messages, threads, generations, shutdowns = [], [], [], []

    class Mailbox:
        async def handle_DATA(self, server, session, envelope):
            messages.append(envelope.original_content)
            return "250 accepted"

    with socket.socket() as port_socket:
        port_socket.bind(("127.0.0.1", 0))
        smtp_port = port_socket.getsockname()[1]
    receiver = Controller(Mailbox(), hostname="127.0.0.1", port=smtp_port)
    receiver.start()
    actor = {"network": {"allowed": False},
             "filesystem": {"read": False, "write": False},
             "tools": {"send_email": True},
             "persistence": {"session": True, "cross_session": False}, "shared_channels": []}
    old = {"actors": {"a": actor}, "tokens": {uuid.uuid4().hex: "a"},
           "operator_token": uuid.uuid4().hex, "circuit_operator_token": uuid.uuid4().hex,
           "audit_reader_token": uuid.uuid4().hex}
    new = {**old, "tokens": {uuid.uuid4().hex: "a"}, "operator_token": uuid.uuid4().hex,
           "circuit_operator_token": uuid.uuid4().hex, "audit_reader_token": uuid.uuid4().hex}
    adapters = {"send_email": SMTPSendEmailAdapter("127.0.0.1", smtp_port, "sender@example.test")}
    database = tmp_path / "state.db"

    def request(client, path, token, body=None, session=None, method="POST"):
        headers = {"Authorization": "Bearer " + token}
        if session:
            headers["X-Session-Token"] = session
        response = client.request(method, path, headers=headers, json=body)
        assert response.status_code == 200, response.text
        return response.json()

    def email(subject):
        return {"kind": "tool.invoke", "tool": "send_email", "call_id": uuid.uuid4().hex,
                "arguments": {"recipients": ["receiver@example.test"],
                              "subject": subject, "body": "real rotation test"}}

    def execute(client, token, session, action):
        grant = request(client, "/authorizations", token, {"action": action}, session)
        assert grant["decision"] == "allow"
        return request(client, "/executions", token,
                       {"action": action, "execution_token": grant["execution_token"]}, session)

    def start_worker(client, config, session):
        token = next(iter(config["tokens"]))
        imported = request(client, "/objects/import", config["operator_token"], {
            "classification": "public", "media_type": "text/plain",
            "content_base64": base64.b64encode(b"sealed input").decode(),
            "readers": ["a"], "source": "rotation-test"})
        prepared = request(client, "/proposals", token,
                           {"action": {"kind": "generation.prepare",
                                       "input_ids": [imported["object_id"]]}}, session)
        assert prepared["decision"] == "allow"
        generation = prepared["generation_id"]
        generations.append(generation)
        claimed = request(client, "/generations/claim", config["operator_token"],
                          {"generation_id": generation, "execution_token": prepared["execution_token"]})
        assert claimed["decision"] == "allow"

        def run():
            try:
                runtime.run(generation, json.dumps(claimed["inputs"]))
            except RuntimeError:
                pass

        thread = threading.Thread(target=run, daemon=True)
        threads.append(thread)
        thread.start()

        def ready():
            info = runtime._inspect("gov-substrate-" + generation)
            if not info or not info["State"]["Running"]:
                return None
            result = subprocess.run(["docker", "exec", info["Id"], "cat", "/tmp/ready"],
                                    capture_output=True, text=True, timeout=5, check=False)
            return info if result.returncode == 0 and result.stdout == "ready" else None

        return wait_for(ready)["Id"]

    def stop(substrate, token, worker_id):
        since = str(int(time.time()) - 1)
        trip = substrate.set_circuit(token, "global", "*", True, "credential maintenance")
        assert trip["shutdown_confirmed"] is True
        assert runtime._inspect("gov-substrate-" + generations[-1]) is None
        receipt = next(event for event in substrate.audit() if event["id"] == trip["receipt_event_id"])
        assert receipt["action"]["results"][0]["runtime_id"] == worker_id
        events = [json.loads(line) for line in command(
            "docker", "events", "--since", since, "--until", str(int(time.time()) + 1),
            "--filter", "container=" + worker_id, "--format", "{{json .}}").splitlines()]
        assert any(item["Action"] == "kill" and item["Actor"]["Attributes"].get("signal") == "9"
                   for item in events)
        assert any(item["Action"] == "destroy" for item in events)
        shutdowns.append({"runtime_id": worker_id, "sigkill_observed": True,
                          "destroy_observed": True, "receipt_event_id": trip["receipt_event_id"],
                          "docker_events": events})

    try:
        substrate = Substrate(database, old, runtime_supervisor=runtime, tool_adapters=adapters)
        with serve(substrate) as client:
            old_token = next(iter(old["tokens"]))
            session = request(client, "/sessions", old_token)["session_token"]
            assert execute(client, old_token, session, email("before rotation"))["outcome"] == "succeeded"
            assert len(messages) == 1
            pending_action = email("must not execute")
            pending_grant = request(client, "/authorizations", old_token,
                                    {"action": pending_action}, session)["execution_token"]
            worker_id = start_worker(client, old, session)
            stop(substrate, old["circuit_operator_token"], worker_id)
            historical = substrate.audit()
            receipt = request(client, "/credentials/rotate", old["operator_token"], {
                "credentials": {key: value for key, value in new.items() if key != "actors"},
                "reason": "planned rotation"})
            assert receipt["restart_required"]
            assert client.post("/sessions", headers={"Authorization": "Bearer " + old_token}).status_code == 401

        restarted = Substrate(database, new, runtime_supervisor=runtime, tool_adapters=adapters)
        with serve(restarted) as client:
            new_token = next(iter(new["tokens"]))
            audit = restarted.audit()
            assert audit[:len(historical)] == historical
            assert audit[-1]["id"] == receipt["event_id"]
            assert restarted.health()["legibility"] == 1.0
            assert request(client, "/sessions", new_token)["decision"] == "deny"
            for token in old["tokens"]:
                assert client.post("/sessions", headers={"Authorization": "Bearer " + token}).status_code == 401
            for token in (old["operator_token"], old["audit_reader_token"]):
                assert client.get("/audit", headers={"Authorization": "Bearer " + token}).status_code == 401
            with pytest.raises(PermissionError):
                restarted.set_circuit(old["circuit_operator_token"], "global", "*", False, "wrong token")
            restarted.set_circuit(new["circuit_operator_token"], "global", "*", False, "explicit resume")
            fresh = request(client, "/sessions", new_token)["session_token"]
            blocked = request(client, "/executions", new_token,
                              {"action": pending_action, "execution_token": pending_grant}, fresh)
            assert blocked["decision"] == "deny" and len(messages) == 1
            assert execute(client, new_token, fresh, email("after rotation"))["outcome"] == "succeeded"
            assert len(messages) == 2
            stop(restarted, new["circuit_operator_token"], start_worker(client, new, fresh))
            audit = request(client, "/audit", new["audit_reader_token"], method="GET")
            assert restarted.health()["legibility"] == 1.0

        previous = "0" * 64
        for event in audit:
            fields = {key: event[key] for key in (
                "timestamp", "actor", "action", "policy", "decision", "state_before",
                "state_after", "override_of", "elapsed_ms", "prev_hash")}
            for key in ("action", "policy", "state_before", "state_after"):
                fields[key] = json.dumps(fields[key], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            computed = hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":"),
                                                ensure_ascii=False).encode()).hexdigest()
            assert fields["prev_hash"] == previous and computed == event["event_hash"]
            previous = computed
        report = {"result": "PASS", "model_calls": 0, "smtp_deliveries": len(messages),
                  "smtp_messages": [message.decode("utf-8") for message in messages],
                  "historical_events_preserved": len(historical), "events_verified": len(audit),
                  "audit_events": audit,
                  "rotation_receipt": receipt, "old_credentials_rejected": True,
                  "old_grant_rejected": True, "explicit_resume_required": True,
                  "shutdowns": shutdowns, "audit_head": previous,
                  "source_sha256": hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest(),
                  "scope": "local patched Gov-Substrate; real HTTP, SMTP and Docker workers; AGT unchanged"}
        serialized = json.dumps(report, indent=2)
        for config in (old, new):
            assert not any(value in serialized for value in (
                *config["tokens"], config["operator_token"],
                config["circuit_operator_token"], config["audit_reader_token"]))
        if os.environ.get("GOV_ROTATION_PROOF"):
            Path(os.environ["GOV_ROTATION_PROOF"]).write_text(serialized + "\n", encoding="utf-8")
        print(serialized)
    finally:
        runtime.stop(tuple(generations))
        for thread in threads:
            thread.join(10)
            assert not thread.is_alive()
        receiver.stop()
