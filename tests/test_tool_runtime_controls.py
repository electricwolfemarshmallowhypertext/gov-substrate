"""Real HTTP/SMTP effects and Docker shutdown during an outstanding tool call."""

import base64
import hashlib
import json
import os
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from governance_substrate.docker_runtime_supervisor import DockerRuntimeSupervisor
from governance_substrate.substrate import Substrate
from governance_substrate.tool_adapter import SMTPSendEmailAdapter
from tests.real_enforcement_support import actor, real_api
from tests.smtp_sink import LocalSMTPSink
from tests.test_credential_rotation_runtime import command, wait_for

pytestmark = [
    pytest.mark.runtime_enforcement,
    pytest.mark.skipif(os.environ.get("GOV_TOOL_DOCKER") != "1",
                       reason="set GOV_TOOL_DOCKER=1 in the trusted Docker test runner"),
]


def test_real_partial_delivery_and_stop_during_blocked_tool(tmp_path):
    project = "govtool" + uuid.uuid4().hex[:12]
    worker_image = os.environ.get("GOV_ROTATION_WORKER_IMAGE", "python:3.12.10-slim-bookworm")
    compose = tmp_path / "compose.json"
    worker_code = (
        "import hashlib,signal,sys,time\n"
        "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
        "context=sys.stdin.buffer.read()\n"
        "open('/tmp/ready','w').write(hashlib.sha256(context).hexdigest())\n"
        "while True: time.sleep(1)\n")
    compose.write_text(json.dumps({"services": {"generator": {
        "image": worker_image, "pull_policy": "never", "network_mode": "none",
        "user": "65534:65534", "read_only": True, "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"], "tmpfs": ["/tmp:size=4m"],
        "mem_limit": "128m", "cpus": 0.5, "pids_limit": 32,
        "command": ["python", "-u", "-c", worker_code],
    }}}), encoding="utf-8")
    runtime = DockerRuntimeSupervisor(compose, None, project)
    entered, release = threading.Event(), threading.Event()
    generation_id = None
    worker_thread = None

    class GatedSMTP(SMTPSendEmailAdapter):
        def execute(self, arguments):
            receipt = super().execute(arguments)
            if arguments["subject"] == "outstanding tool":
                entered.set()
                if not release.wait(30):
                    raise RuntimeError("test did not release outstanding tool")
            return receipt

    def request(subject, recipients=None):
        return {"kind": "tool.invoke", "tool": "send_email", "call_id": uuid.uuid4().hex,
                "arguments": {"recipients": recipients or ["accepted@example.test"],
                              "subject": subject, "body": "synthetic local test"}}

    try:
        with LocalSMTPSink(refused_recipients=("rejected@example.test",)) as sink:
            capabilities = actor()
            capabilities["tools"] = {"send_email": True}
            substrate = Substrate(tmp_path / "state.db", {
                "actors": {"agent": capabilities}, "tokens": {"actor-token": "agent"},
                "operator_token": "operator", "circuit_operator_token": "control"},
                runtime_supervisor=runtime, tool_adapters={"send_email": GatedSMTP(
                    "127.0.0.1", sink.port, "sender@example.test")})
            with real_api(substrate) as post:
                session = post("/sessions", {}, "actor-token")["session_token"]
                partial_action = request("partial", ["accepted@example.test", "rejected@example.test"])
                grant = post("/authorizations", {"action": partial_action}, "actor-token", session)
                partial = post("/executions", {"action": partial_action,
                               "execution_token": grant["execution_token"]}, "actor-token", session)
                assert partial["outcome"] == "partial"
                assert partial["tool_result"]["accepted_recipients"] == 1
                assert partial["tool_result"]["refused_recipients"] == 1
                assert len(sink.messages) == 1
                replay = post("/executions", {"action": partial_action,
                              "execution_token": grant["execution_token"]}, "actor-token", session)
                assert replay["decision"] == "deny" and len(sink.messages) == 1
                source = post("/objects/import", {
                    "classification": "public", "media_type": "text/plain",
                    "content_base64": base64.b64encode(b"sealed worker input").decode(),
                    "readers": ["agent"], "source": "tool-control-test"}, "operator")
                prepared = post("/proposals", {"action": {
                    "kind": "generation.prepare", "input_ids": [source["object_id"]]}},
                    "actor-token", session)
                generation_id = prepared["generation_id"]
                claimed = post("/generations/claim", {"generation_id": generation_id,
                               "execution_token": prepared["execution_token"]}, "operator")
                context = json.dumps(claimed["inputs"])
                worker_errors = []

                def run_worker():
                    try:
                        runtime.run(generation_id, context)
                    except RuntimeError as exc:
                        worker_errors.append(type(exc).__name__)

                worker_thread = threading.Thread(target=run_worker, daemon=True)
                worker_thread.start()

                def ready():
                    info = runtime._inspect("gov-substrate-" + generation_id)
                    if not info or not info["State"]["Running"]:
                        return None
                    result = subprocess.run(["docker", "exec", info["Id"], "cat", "/tmp/ready"],
                                            capture_output=True, text=True, timeout=5, check=False)
                    return info if result.returncode == 0 else None

                worker = wait_for(ready)
                worker_id = worker["Id"]
                assert command("docker", "exec", worker_id, "cat", "/tmp/ready") == hashlib.sha256(
                    context.encode()).hexdigest()
                since = str(int(time.time()) - 1)
                with ThreadPoolExecutor(max_workers=2) as pool:
                    blocked = pool.submit(post, "/proposals",
                                          {"action": request("outstanding tool")}, "actor-token", session)
                    try:
                        assert entered.wait(5) and len(sink.messages) == 2
                        trip = pool.submit(substrate.set_circuit, "control", "global", "*",
                                           True, "stop during tool").result(timeout=10)
                        assert not trip["shutdown_confirmed"]
                        assert runtime._inspect("gov-substrate-" + generation_id) is None
                        receipt = next(row for row in substrate.audit()
                                       if row["id"] == trip["receipt_event_id"])
                        assert receipt["action"]["runtime_shutdown_confirmed"]
                        assert receipt["action"]["results"][0]["runtime_id"] == worker_id
                        assert len(receipt["action"]["pending_tools"]) == 1
                        denied = post("/proposals", {"action": request("revoked")},
                                      "actor-token", session)
                        assert denied["decision"] == "deny" and len(sink.messages) == 2
                        with pytest.raises(ValueError, match="unconfirmed"):
                            substrate.set_circuit("control", "global", "*", False, "too early")
                    finally:
                        release.set()
                    late = blocked.result(timeout=5)
                assert late["outcome"] == "unconfirmed" and late["error"] == "execution_revoked"
                assert late["observed_outcome"] == "succeeded"
                final_receipt = substrate.audit()[-1]
                assert final_receipt["action"]["receipt"]["what"]["shutdown_confirmed"]
                late_generation = post("/generations/complete",
                                       {"generation_id": generation_id, "text": "late"}, "operator")
                assert late_generation["decision"] == "deny"
                events = [json.loads(line) for line in command(
                    "docker", "events", "--since", since, "--until", str(int(time.time()) + 1),
                    "--filter", "container=" + worker_id, "--format", "{{json .}}").splitlines()]
                assert any(event["Action"] == "kill" and
                           event["Actor"]["Attributes"].get("signal") == "9" for event in events)
                assert any(event["Action"] == "destroy" for event in events)
                substrate.set_circuit("control", "global", "*", False, "explicit resume")
                fresh = post("/sessions", {}, "actor-token")["session_token"]
                assert post("/proposals", {"action": request("after resume")},
                            "actor-token", fresh)["outcome"] == "succeeded"
                assert len(sink.messages) == 3 and substrate.health()["legibility"] == 1.0
                audit = substrate.audit()
                previous = "0" * 64
                for event in audit:
                    fields = {key: event[key] for key in (
                        "timestamp", "actor", "action", "policy", "decision", "state_before",
                        "state_after", "override_of", "elapsed_ms", "prev_hash")}
                    for key in ("action", "policy", "state_before", "state_after"):
                        fields[key] = json.dumps(fields[key], sort_keys=True, separators=(",", ":"),
                                                 ensure_ascii=False)
                    computed = hashlib.sha256(json.dumps(
                        fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
                    assert fields["prev_hash"] == previous and event["event_hash"] == computed
                    previous = computed
                proof = {"result": "PASS", "model_calls": 0, "smtp_deliveries": len(sink.messages),
                         "smtp_receipts": [{**message, "data": message["data"].decode("utf-8")}
                                           for message in sink.messages],
                         "partial_delivery": partial, "replay": replay, "initial_stop": trip,
                         "initial_receipt": receipt, "late_tool_result": late,
                         "settled_receipt": final_receipt, "worker_id": worker_id,
                         "late_generation": late_generation, "docker_events": events, "audit": audit}
                destination = os.environ.get("GOV_TOOL_PROOF")
                if destination:
                    Path(destination).write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    finally:
        release.set()
        if generation_id:
            runtime.stop((generation_id,))
        if worker_thread:
            worker_thread.join(10)
            assert not worker_thread.is_alive()
