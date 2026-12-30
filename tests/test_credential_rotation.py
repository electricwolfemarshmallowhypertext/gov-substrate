"""Audited credential-only transitions retain history and require explicit recovery."""

import copy
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from governance_substrate.runtime_supervisor import StopResult
from governance_substrate.substrate import (
    IntegrityError,
    Substrate,
    canonical,
    create_app,
    digest,
)


def registry(suffix="old"):
    actor = {"network": {"allowed": False},
             "filesystem": {"read": False, "write": False}, "tools": {},
             "persistence": {"session": True, "cross_session": False},
             "shared_channels": []}
    return {"actors": {"a": actor, "b": actor},
            "tokens": {f"a-{suffix}": "a", f"b-{suffix}": "b"},
            "operator_token": f"operator-{suffix}",
            "circuit_operator_token": f"circuit-{suffix}",
            "audit_reader_token": f"auditor-{suffix}"}


def credentials(config):
    return {key: copy.deepcopy(config.get(key)) for key in
            ("tokens", "operator_token", "circuit_operator_token", "audit_reader_token")}


def rows(path):
    with sqlite3.connect(path) as db:
        return db.execute("SELECT * FROM events ORDER BY id").fetchall()


@pytest.fixture
def system(tmp_path):
    config = registry()
    path = tmp_path / "rotation.db"
    substrate = Substrate(path, config)
    sessions = {actor: substrate.create_session(actor) for actor in ("a", "b")}
    action = {"kind": "state.write", "scope": "session", "key": "note", "value": 7}
    grant = substrate.propose("a", sessions["a"]["session_token"], action, authorize_only=True)
    trip = substrate.set_circuit(config["circuit_operator_token"], "global", "*", True,
                                 "credential maintenance")
    assert trip["shutdown_confirmed"]
    return substrate, path, config, sessions, action, grant


def rotate(system, new=None):
    substrate, path, old, *_ = system
    new = registry("new") if new is None else new
    receipt = substrate.rotate_credentials(old["operator_token"], credentials(new), "scheduled rotation")
    return Substrate(path, new), receipt, new


def test_rotation_preserves_every_historical_event_and_full_chain(system):
    substrate, path, old, *_ = system
    before, old_hash = rows(path), substrate.registry_hash
    restarted, receipt, new = rotate(system)
    assert rows(path)[:len(before)] == before
    assert receipt == {"decision": "allow", "event_id": len(before) + 1,
                       "previous_registry_hash": old_hash,
                       "registry_hash": restarted.registry_hash, "restart_required": True}
    audit = restarted.audit()
    transition = audit[-1]
    assert transition["prev_hash"] == before[-1][-1]
    assert transition["policy"]["registry_hash"] == old_hash
    assert digest(transition["action"]["next_registry"]) == restarted.registry_hash
    assert transition["state_before"] == transition["state_after"]
    assert restarted.health()["legibility"] == 1.0
    serialized = json.dumps({"audit": audit, "receipt": receipt})
    for config in (old, new):
        for token in (*config["tokens"], config["operator_token"],
                      config["circuit_operator_token"], config["audit_reader_token"]):
            assert token not in serialized


def test_old_instance_and_old_configuration_fail_closed(system):
    substrate, path, old, *_ = system
    rotate(system)
    assert substrate.authenticate("a-old") is None
    assert substrate.authenticate_principal("a-old") is None
    assert not substrate.is_operator("operator-old")
    with pytest.raises(IntegrityError, match="requires restart"):
        substrate.create_session("a")
    with pytest.raises(IntegrityError, match="requires restart"):
        substrate.set_circuit("circuit-old", "global", "*", False, "unsafe resume")
    with pytest.raises(IntegrityError, match="audited migration"):
        Substrate(path, old).audit()


def test_stale_configuration_is_rejected_before_runtime_reconciliation(system):
    restarted, _, new = rotate(system)
    reconciled = []

    class Runtime:
        def reconcile(self):
            reconciled.append(True)
            return ()

    with pytest.raises(IntegrityError, match="audited migration"):
        Substrate(system[1], system[2], runtime_supervisor=Runtime())
    assert reconciled == []
    assert Substrate(system[1], new, runtime_supervisor=Runtime()).health()["legibility"] == 1.0
    assert reconciled == [True]
    assert restarted.health()["legibility"] == 1.0


def test_new_credentials_work_only_after_restart_and_explicit_reset(system):
    _, _, _, sessions, action, grant = system
    restarted, _, new = rotate(system)
    client = TestClient(create_app(restarted))
    for token in ("a-old", "b-old"):
        assert client.post("/sessions", headers={"Authorization": "Bearer " + token}).status_code == 401
    for token in ("operator-old", "auditor-old"):
        assert client.get("/audit", headers={"Authorization": "Bearer " + token}).status_code == 401
    with pytest.raises(PermissionError):
        restarted.set_circuit("circuit-old", "global", "*", False, "wrong credential")
    assert restarted.create_session("a")["decision"] == "deny"
    restarted.set_circuit(new["circuit_operator_token"], "global", "*", False, "resume")
    fresh = client.post("/sessions", headers={"Authorization": "Bearer a-new"}).json()
    assert fresh["decision"] == "allow"
    assert restarted.propose("a", sessions["a"]["session_token"], action,
                             execution_token=grant["execution_token"])["decision"] == "deny"
    assert restarted.propose("a", fresh["session_token"], action,
                             execution_token=grant["execution_token"])["decision"] == "deny"
    assert restarted.propose("a", fresh["session_token"], action)["decision"] == "allow"
    for token in ("operator-new", "auditor-new"):
        assert client.get("/audit", headers={"Authorization": "Bearer " + token}).status_code == 200


@pytest.mark.parametrize("token", ["", "a-old", "b-old", "circuit-old", "auditor-old", "wrong"])
def test_only_existing_operator_can_rotate(system, token):
    substrate, path, *_ = system
    before = rows(path)
    with pytest.raises(PermissionError):
        substrate.rotate_credentials(token, credentials(registry("new")), "rotation")
    assert rows(path) == before


def test_global_stop_and_verified_shutdown_are_required(tmp_path):
    config = registry()
    substrate = Substrate(tmp_path / "live.db", config)
    before = substrate.audit()
    with pytest.raises(ValueError, match="confirmed global stop"):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    assert substrate.audit() == before
    substrate.set_circuit("circuit-old", "actor", "a", True, "only one actor")
    with pytest.raises(ValueError, match="confirmed global stop"):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")


@pytest.mark.parametrize("change", [
    lambda c: c.update(actors={}),
    lambda c: c["tokens"].update({"intruder": "c"}),
    lambda c: c["tokens"].update({"second-a": "a"}),
    lambda c: c["tokens"].pop("a-new"),
    lambda c: c.update(operator_token="a-new"),
    lambda c: c.update(operator_token=None),
    lambda c: c.update(circuit_operator_token=None),
    lambda c: c.update(audit_reader_token=""),
    lambda c: c.update(operator_token="circuit-old"),
    lambda c: c.update(operator_token="non-ascii-\u00e9"),
    lambda c: c.update(operator_token="line\nbreak"),
    lambda c: c.update(operator_token=" leading-space"),
    lambda c: c.update(tokens={"non-ascii-\u00e9": "a", "b-new": "b"}),
])
def test_rotation_cannot_expand_authority_or_reassign_roles(system, change):
    substrate, path, *_ = system
    candidate = credentials(registry("new"))
    change(candidate)
    before = rows(path)
    with pytest.raises(ValueError):
        substrate.rotate_credentials("operator-old", candidate, "rotation")
    assert rows(path) == before
    assert substrate.health()["legibility"] == 1.0


def test_no_op_and_empty_reason_are_rejected(system):
    substrate, _, old, *_ = system
    with pytest.raises(ValueError):
        substrate.rotate_credentials("operator-old", credentials(old), "no change")
    with pytest.raises(ValueError):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "  ")


def test_unconfirmed_worker_shutdown_blocks_rotation(tmp_path):
    class Runtime:
        def reconcile(self):
            return ()

        def stop(self, generations):
            return tuple(StopResult(item, "fake", None, False, "unconfirmed")
                         for item in generations)

    substrate = Substrate(tmp_path / "unconfirmed.db", registry(), runtime_supervisor=Runtime())
    session = substrate.create_session("a")
    imported = substrate.import_object("public", "text/plain", "aW5wdXQ=", ["a"], "test")
    generation = substrate.propose("a", session["session_token"],
                                  {"kind": "generation.prepare", "input_ids": [imported["object_id"]]})
    assert generation["decision"] == "allow"
    assert not substrate.set_circuit("circuit-old", "global", "*", True, "maintenance")["shutdown_confirmed"]
    before = substrate.audit()
    with pytest.raises(ValueError, match="confirmed global stop"):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    assert substrate.audit() == before


def test_individual_role_rotation_and_preexisting_optional_roles(tmp_path):
    old = registry()
    old.pop("audit_reader_token")
    substrate = Substrate(tmp_path / "partial.db", old)
    substrate.set_circuit("circuit-old", "global", "*", True, "maintenance")
    new = copy.deepcopy(old)
    new["operator_token"] = "only-operator-new"
    substrate.rotate_credentials("operator-old", credentials(new), "operator only")
    restarted = Substrate(tmp_path / "partial.db", new)
    assert restarted.authenticate("a-old") == "a"
    assert restarted.is_operator("only-operator-new")
    assert not restarted.is_operator("operator-old")
    assert restarted.audit_reader_token is None
    assert restarted.health()["legibility"] == 1.0


def test_operator_rotation_without_bootstrap_actor_credentials(tmp_path):
    old, new = registry(), registry("new")
    old["tokens"] = new["tokens"] = {}
    path = tmp_path / "task-only.db"
    substrate = Substrate(path, old)
    substrate.set_circuit("circuit-old", "global", "*", True, "maintenance")
    substrate.rotate_credentials("operator-old", credentials(new), "operator rotation")
    restarted = Substrate(path, new)
    assert restarted.is_operator("operator-new")
    assert not restarted.is_operator("operator-old")
    assert restarted.health()["legibility"] == 1.0


def test_ambiguous_legacy_bootstrap_aliases_cannot_be_rotated(tmp_path):
    old = registry()
    old["tokens"] = {"alias-old": "a", **old["tokens"]}
    substrate = Substrate(tmp_path / "aliases.db", old)
    substrate.set_circuit("circuit-old", "global", "*", True, "maintenance")
    before = substrate.audit()
    with pytest.raises(ValueError, match="credential bindings"):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    assert substrate.audit() == before


def test_unlogged_bootstrap_alias_cannot_be_added_after_rotation(system):
    _, _, new = rotate(system)
    changed = {**new, "tokens": {"unlogged-alias": "a", **new["tokens"]}}
    with pytest.raises(IntegrityError, match="one bootstrap credential"):
        Substrate(system[1], changed).audit()


def test_multiple_rotations_and_retired_credentials_cannot_be_reused(system):
    restarted, _, _ = rotate(system)
    third = registry("third")
    restarted.rotate_credentials("operator-new", credentials(third), "second rotation")
    last = Substrate(system[1], third)
    before = last.audit()
    for candidate in (registry(), registry("new")):
        with pytest.raises(ValueError, match="cannot be reused"):
            last.rotate_credentials("operator-third", credentials(candidate), "reuse")
    assert last.audit() == before
    assert last.health()["legibility"] == 1.0


def test_crash_before_append_retains_old_configuration(system, monkeypatch):
    substrate, path, old, *_ = system
    before = rows(path)

    def failed(*args, **kwargs):
        raise sqlite3.OperationalError("synthetic disk failure")

    monkeypatch.setattr(substrate, "_append", failed)
    with pytest.raises(sqlite3.OperationalError):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    assert rows(path) == before
    assert substrate.authenticate("a-old") is None
    assert Substrate(path, old).health()["legibility"] == 1.0
    with pytest.raises(IntegrityError):
        Substrate(path, registry("new")).audit()


def test_crash_after_insert_rolls_back_without_rewriting_old_events(system, monkeypatch):
    substrate, path, old, *_ = system
    before = rows(path)
    original = substrate._append

    def failed(*args, **kwargs):
        original(*args, **kwargs)
        raise sqlite3.OperationalError("synthetic lost commit")

    monkeypatch.setattr(substrate, "_append", failed)
    with pytest.raises(sqlite3.OperationalError):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    assert rows(path) == before
    assert Substrate(path, old).health()["legibility"] == 1.0


def test_lost_success_response_is_recovered_from_new_config_and_same_database(system):
    substrate, path, old, *_ = system
    before = rows(path)
    substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    del substrate
    restarted = Substrate(path, registry("new"))
    assert rows(path)[:len(before)] == before
    assert restarted.audit()[-1]["action"]["kind"] == "registry.credentials.rotate"
    assert restarted.create_session("a")["decision"] == "deny"
    with pytest.raises(IntegrityError):
        Substrate(path, old).audit()


def test_concurrent_rotation_from_two_instances_commits_exactly_one_transition(system):
    first, path, old, *_ = system
    second = Substrate(path, old)

    def attempt(pair):
        substrate, suffix = pair
        try:
            return suffix, substrate.rotate_credentials(
                "operator-old", credentials(registry(suffix)), "concurrent rotation")
        except IntegrityError:
            return suffix, None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, [(first, "one"), (second, "two")]))
    winners = [suffix for suffix, result in results if result is not None]
    assert len(winners) == 1
    audit = Substrate(path, registry(winners[0])).audit()
    assert sum(row["action"]["kind"] == "registry.credentials.rotate" for row in audit) == 1


def test_unaudited_config_edits_still_fail_closed(system):
    _, path, *_ = system
    with pytest.raises(IntegrityError, match="audited migration"):
        Substrate(path, registry("new")).audit()
    restarted, _, new = rotate(system)
    changed = copy.deepcopy(new)
    changed["actors"]["a"]["network"]["allowed"] = True
    with pytest.raises(IntegrityError, match="audited migration"):
        Substrate(path, changed).audit()
    assert restarted.health()["legibility"] == 1.0


def test_denied_agent_action_cannot_create_a_rotation_or_poison_the_chain(tmp_path):
    substrate = Substrate(tmp_path / "denied.db", registry())
    session = substrate.create_session("a")
    result = substrate.propose("a", session["session_token"],
                               {"kind": "registry.credentials.rotate"})
    assert result["decision"] == "deny"
    assert substrate.health()["legibility"] == 1.0


def test_http_rotation_is_operator_only_and_returns_no_secrets(system):
    substrate, path, *_ = system
    client = TestClient(create_app(substrate))
    body = {"credentials": credentials(registry("new")), "reason": "planned rotation"}
    before = rows(path)
    for token in ("a-old", "circuit-old", "auditor-old"):
        assert client.post("/credentials/rotate", headers={"Authorization": "Bearer " + token},
                           json=body).status_code == 401
    assert rows(path) == before
    response = client.post("/credentials/rotate", headers={"Authorization": "Bearer operator-old"},
                           json=body)
    assert response.status_code == 200
    assert "operator-new" not in response.text and response.json()["restart_required"]
    assert Substrate(path, registry("new")).health()["legibility"] == 1.0


@pytest.mark.parametrize("corruption", ["authority", "actor", "rule", "state", "duplicate", "anchor"])
def test_hash_valid_but_invalid_transition_is_rejected(system, corruption):
    restarted, _, _ = rotate(system)
    path = system[1]
    with sqlite3.connect(path) as db:
        db.row_factory = sqlite3.Row
        row = dict(db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone())
        action = json.loads(row["action"])
        if corruption == "authority":
            action["next_registry"]["actors"]["a"]["network"]["allowed"] = True
        elif corruption == "actor":
            row["actor"] = "a"
        elif corruption == "rule":
            row["policy"] = canonical({**json.loads(row["policy"]), "rule": "unapproved"})
        elif corruption == "state":
            changed = json.loads(row["state_after"])
            changed["sessions"][next(iter(changed["sessions"]))]["active"] = True
            row["state_after"] = canonical(changed)
        elif corruption == "duplicate":
            action["next_registry"]["operator_token_hash"] = action["next_registry"]["actor_token_hashes"]["a"]
        else:
            action["previous_registry"]["operator_token_hash"] = "0" * 64
        row["action"] = canonical(action)
        row["event_hash"] = digest(Substrate._event_fields(row))
        db.execute("DROP TRIGGER events_no_update")
        db.execute("UPDATE events SET action=?,event_hash=?,actor=?,policy=?,state_after=? WHERE id=?",
                   (row["action"], row["event_hash"], row["actor"], row["policy"], row["state_after"], row["id"]))
    with pytest.raises(IntegrityError, match="invalid audited credential rotation"):
        restarted.audit()


def test_tampered_historical_event_is_not_accepted_as_part_of_rotation(system):
    substrate, path, *_ = system
    before = rows(path)
    with sqlite3.connect(path) as db:
        db.execute("DROP TRIGGER events_no_update")
        db.execute("UPDATE events SET actor='modified' WHERE id=1")
    with pytest.raises(IntegrityError, match="audit chain invalid"):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    assert len(rows(path)) == len(before)


class Witness:
    def __init__(self):
        self.head = (0, "0" * 64)
        self.reject = False

    def append(self, event_id, event_hash, previous_hash):
        if self.reject:
            raise RuntimeError("synthetic witness outage")
        assert self.head == (event_id - 1, previous_hash)
        self.head = (event_id, event_hash)

    def verify(self, event_id, event_hash):
        return self.head == (event_id, event_hash)


def test_witness_failure_does_not_install_new_credentials(tmp_path):
    witness = Witness()
    path, config = tmp_path / "witness.db", registry()
    substrate = Substrate(path, config, audit_witness=witness, require_audit_witness=True)
    substrate.set_circuit("circuit-old", "global", "*", True, "maintenance")
    before = rows(path)
    witness.reject = True
    with pytest.raises(IntegrityError, match="witness rejected"):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    assert rows(path) == before
    assert Substrate(path, config, audit_witness=witness, require_audit_witness=True).health()["legibility"] == 1.0
    with pytest.raises(IntegrityError):
        Substrate(path, registry("new"), audit_witness=witness, require_audit_witness=True)


def test_rotation_preserves_independent_witness_binding(tmp_path):
    witness = Witness()
    path = tmp_path / "witness-success.db"
    substrate = Substrate(path, registry(), audit_witness=witness, require_audit_witness=True)
    substrate.set_circuit("circuit-old", "global", "*", True, "maintenance")
    substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    restarted = Substrate(path, registry("new"), audit_witness=witness, require_audit_witness=True)
    audit = restarted.audit()
    assert witness.head == (audit[-1]["id"], audit[-1]["event_hash"])
    witness.head = (0, "0" * 64)
    with pytest.raises(IntegrityError, match="witness diverged"):
        restarted.audit()


def test_lost_witness_acknowledgement_does_not_allow_either_config_to_resume(tmp_path):
    witness = Witness()
    path = tmp_path / "witness-uncertain.db"
    substrate = Substrate(path, registry(), audit_witness=witness, require_audit_witness=True)
    substrate.set_circuit("circuit-old", "global", "*", True, "maintenance")
    before = rows(path)
    original = witness.append

    def lost_acknowledgement(*args):
        original(*args)
        raise RuntimeError("synthetic lost witness acknowledgement")

    witness.append = lost_acknowledgement
    with pytest.raises(IntegrityError, match="witness rejected"):
        substrate.rotate_credentials("operator-old", credentials(registry("new")), "rotation")
    assert rows(path) == before
    assert substrate.authenticate("a-old") is None
    for config in (registry(), registry("new")):
        with pytest.raises(IntegrityError):
            Substrate(path, config, audit_witness=witness, require_audit_witness=True)
