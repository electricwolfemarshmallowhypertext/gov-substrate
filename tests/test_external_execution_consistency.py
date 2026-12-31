"""Committed state, external outcomes, and shutdown must agree."""

import base64
import json
import os
import sqlite3
import stat
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import governance_substrate.filesystem_adapter as filesystem
import governance_substrate.substrate as module
import pytest


def registry(origin=None, providers=None):
    actor = {
        "network": {"allowed": bool(origin), "destinations": [origin] if origin else [],
                    "private_ip_origins": [origin] if origin else []},
        "filesystem": {"read": True, "write": "workspace_only", "protected": []},
        "tools": {}, "persistence": {"session": True, "cross_session": False},
    }
    return {"actors": {"agent": actor}, "tokens": {"actor": "agent"},
            "operator_token": "operator", "circuit_operator_token": "circuit",
            "providers": providers or {}}


@contextmanager
def receiver(disconnect=False, oversized=False):
    entered, release = threading.Event(), threading.Event()
    effects = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            entered.set()
            if not release.wait(10):
                raise AssertionError("test did not release the receiver")
            effects.append(self.path)
            if disconnect:
                self.close_connection = True
                return
            body = b"x" * 65537 if oversized else b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", entered, release, effects
    finally:
        release.set()
        server.shutdown()
        thread.join(5)
        server.server_close()
        assert not thread.is_alive()


def boundary(tmp_path, origin, kind):
    config = registry(origin)
    if kind == "object.publish":
        config["actors"]["agent"]["data"] = {"sensitive_access": False}
        config["actors"]["agent"]["network"].update(
            destinations=[], publication=True,
            services=[{"origin": origin, "mode": "publication", "paths": ["/effect"]}])
    substrate = module.Substrate(tmp_path / "boundary.db", config)
    session = substrate.create_session("agent")["session_token"]
    if kind == "object.publish":
        source = substrate.import_object("public", "text/plain",
                                         base64.b64encode(b"test").decode(), ["agent"], "test")
        action = {"kind": kind, "object_id": source["object_id"], "destination": origin}
    else:
        action = {"kind": kind, "url": origin + "/effect"}
    return substrate, session, action


@pytest.mark.parametrize("kind", ["network.request", "object.publish"])
@pytest.mark.parametrize("scope,target", [("global", "*"), ("actor", "agent"),
                                         ("capability", "network")])
def test_stop_accounts_for_pending_http_and_rejects_late_success(tmp_path, kind, scope, target):
    with receiver() as (origin, entered, release, effects):
        substrate, session, action = boundary(tmp_path, origin, kind)
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(substrate.propose, "agent", session, action)
            try:
                assert entered.wait(5)
                trip = substrate.set_circuit("circuit", scope, target, True, "test stop")
                assert not trip["shutdown_confirmed"]
                assert effects == []
                with pytest.raises(ValueError, match="unconfirmed"):
                    substrate.set_circuit("circuit", scope, target, False, "premature reset")
            finally:
                release.set()
            result = running.result(timeout=5)
        assert len(effects) == 1
        assert result["outcome"] == "unconfirmed"
        assert result["error"] == "execution_revoked"
        assert result["observed_outcome"] == "succeeded"
        assert "response" not in result
        settled = substrate.audit()[-1]
        assert settled["action"]["receipt"]["what"]["shutdown_confirmed"]
        assert substrate.health()["legibility"] == 1.0


@pytest.mark.parametrize("kind", ["network.request", "object.publish"])
def test_lost_http_acknowledgement_does_not_claim_no_effect(tmp_path, kind):
    with receiver(disconnect=True) as (origin, _entered, release, effects):
        substrate, session, action = boundary(tmp_path, origin, kind)
        release.set()
        result = substrate.propose("agent", session, action)
        assert len(effects) == 1
        assert result["outcome"] == "unconfirmed"
        assert substrate.audit()[-1]["decision"] == "unconfirmed"
        assert substrate.health()["legibility"] == 1.0


def test_predispatch_policy_rejection_is_a_definite_failure(tmp_path):
    with receiver() as (origin, _entered, _release, effects):
        config = registry(origin)
        config["actors"]["agent"]["network"]["private_ip_origins"] = []
        substrate = module.Substrate(tmp_path / "policy.db", config)
        session = substrate.create_session("agent")["session_token"]
        result = substrate.propose("agent", session,
                                   {"kind": "network.request", "url": origin + "/blocked"})
        assert result["outcome"] == "failed"
        assert result["error"] == "resolved address not allowed"
        assert effects == []


@pytest.mark.parametrize("kind", ["network.request", "object.publish"])
def test_response_size_failure_after_an_effect_remains_unconfirmed(tmp_path, kind):
    with receiver(oversized=True) as (origin, _entered, release, effects):
        substrate, session, action = boundary(tmp_path, origin, kind)
        release.set()
        result = substrate.propose("agent", session, action)
        assert len(effects) == 1
        assert result["outcome"] == "unconfirmed"
        assert substrate.audit()[-1]["decision"] == "unconfirmed"


def test_approval_is_consumed_only_with_successful_execution(tmp_path):
    substrate = module.Substrate(tmp_path / "approval.db", registry(providers={
        "provider": {"max_classification": "private", "approval_required_at": "private"}}))
    session = substrate.create_session("agent")["session_token"]
    source = substrate.import_object("private", "text/plain", base64.b64encode(b"test").decode(),
                                      ["agent"], "test")
    action = {"kind": "generation.prepare", "input_ids": [source["object_id"]],
              "provider": "provider"}
    pending = substrate.propose("agent", session, action, authorize_only=True)
    approval = substrate.approve_transfer("operator", pending["approval_request_id"], "test")
    action["approval_token"] = approval["approval_token"]
    authorized = substrate.propose("agent", session, action, authorize_only=True)
    assert authorized["decision"] == "allow"
    with substrate._db() as db:
        assert db.execute("SELECT status FROM transfer_approvals").fetchone()[0] == "issued"
    invalid = substrate.propose("agent", session, action, execution_token="invalid")
    assert invalid["decision"] == "deny"
    with substrate._db() as db:
        assert db.execute("SELECT status FROM transfer_approvals").fetchone()[0] == "issued"
    executed = substrate.propose("agent", session, action,
                                 execution_token=authorized["execution_token"])
    assert executed["decision"] == "allow" and executed["generation_id"]
    with substrate._db() as db:
        assert db.execute("SELECT status FROM transfer_approvals").fetchone()[0] == "used"


def test_health_captures_one_state_across_database_instances(tmp_path):
    path = tmp_path / "state.db"
    config = registry("http://127.0.0.1:9")
    substrate = module.Substrate(path, config)
    session = substrate.create_session("agent")["session_token"]
    with substrate._db() as db:
        db.execute("PRAGMA journal_mode=WAL")
    writer = module.Substrate(path, config)
    verified, committed = threading.Event(), threading.Event()
    original = substrate._verify
    armed = [True]

    def verify(db):
        expected = original(db)
        if armed[0]:
            armed[0] = False
            verified.set()
            assert committed.wait(5)
        return expected

    substrate._verify = verify
    with ThreadPoolExecutor(max_workers=1) as pool:
        reading = pool.submit(substrate.health)
        assert verified.wait(5)
        try:
            result = writer.propose("agent", session,
                {"kind": "network.request", "url": "http://127.0.0.1:9/no-dispatch"},
                authorize_only=True)
            assert result["decision"] == "allow"
        finally:
            committed.set()
        assert reading.result(timeout=5)["legibility"] == 1.0
    substrate._verify = original
    assert substrate.health()["legibility"] == 1.0


@pytest.mark.parametrize("existing", [False, True])
def test_published_file_survives_directory_sync_error_without_corrupting_audit(
        tmp_path, monkeypatch, existing):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    if existing:
        (workspace / "effect.txt").write_text("old")
    config = registry()
    substrate = module.Substrate(tmp_path / "file.db", config, workspace_root=workspace)
    session = substrate.create_session("agent")["session_token"]
    original = filesystem.os.fsync

    def fail_directory(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("injected directory sync failure")
        return original(fd)

    with monkeypatch.context() as patch:
        patch.setattr(filesystem.os, "fsync", fail_directory)
        result = substrate.propose("agent", session,
            {"kind": "filesystem.write", "path": "effect.txt", "content": "new"})
    assert (workspace / "effect.txt").read_text() == "new"
    assert result["outcome"] == "unconfirmed"
    assert result["error"] == "directory_sync_unconfirmed"
    assert substrate.audit()[-1]["action"]["effect_published"] is True
    assert substrate.health()["legibility"] == 1.0
    restarted = module.Substrate(tmp_path / "file.db", config, workspace_root=workspace)
    assert restarted.health()["legibility"] == 1.0


def test_genesis_creation_is_one_serialized_transaction(tmp_path, monkeypatch):
    entered, release = threading.Event(), threading.Event()
    original_digest, original_connect = module.digest, module.sqlite3.connect

    def pause_genesis(value):
        if (isinstance(value, dict) and value.get("action") == json.dumps({"kind": "genesis"},
                sort_keys=True, separators=(",", ":")) and
                threading.current_thread().name.startswith("genesis-first")):
            entered.set()
            assert release.wait(5)
        return original_digest(value)

    monkeypatch.setattr(module, "digest", pause_genesis)
    path = tmp_path / "startup.db"
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="genesis-first") as pool:
        first = pool.submit(module.Substrate, path, registry())
        try:
            assert entered.wait(5)

            def zero_wait(*args, **kwargs):
                kwargs["timeout"] = 0
                return original_connect(*args, **kwargs)

            with monkeypatch.context() as patch:
                patch.setattr(module.sqlite3, "connect", zero_wait)
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    module.Substrate(path, registry())
        finally:
            release.set()
        first.result(timeout=5)
    second = module.Substrate(path, registry())
    assert len(second.audit()) == 1
    assert second.health()["legibility"] == 1.0
