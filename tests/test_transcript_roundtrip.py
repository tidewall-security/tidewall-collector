"""Installed Collector, production HTTP endpoints, and migrated Server storage."""

import json

import pytest

import test_foundation_roundtrip as foundation
from test_codex_transcript import META, PROMPT, item, snapshot
from test_foundation_roundtrip import fixture, scoped_items
from test_selected_session_cli import (
    PROFILE,
    assert_refused,
    import_counts,
    import_session,
)

fleet = foundation.fleet
installed = foundation.installed

pytestmark = pytest.mark.parametrize("fleet", ["audit-collection"], indirect=True)

V1 = "/v1/collector/observations"
V2 = "/v2/collector/observations"
HEARTBEAT = "/v1/collector/heartbeat"

ROLLOUT = snapshot(
    META,
    {"type": "turn_context", "payload": {"cwd": "/private/context-canary"}},
    PROMPT,
    {"type": "event_msg", "payload": {"type": "task_complete"}},
    item(
        "function_call",
        name="exec_command",
        call_id="private-call-canary",
        arguments='{"cmd":"cat /private/file-canary","url":"https://url-canary.invalid"}',
    ),
    item("function_call_output", call_id="private-call-canary", output="output-canary"),
    item("function_call_output", call_id="orphan-call-canary", output="orphan-canary"),
    {"type": "future-record-canary", "payload": {"secret": "secret-canary"}},
)


def select(f, path, *, state="A", independent=False, replayed=False):
    return import_counts(
        import_session(f, path, state=state, independent=independent),
        observations=6,
        noops=2,
        gaps=2,
        replayed=replayed,
    )


def local_status(f, state="A"):
    return json.loads(f.call("status", state).stdout)


def ship(f, count, *options, state="A"):
    result = f.call("ship", state, *options)
    assert json.loads(result.stdout) == {"acknowledged": count}
    assert result.stderr == ""


def wire_audit(f):
    records = [
        json.loads(line)
        for line in (f.root / "collection-wire.jsonl").read_text().splitlines()
    ]
    assert all(not content_seen for *_, content_seen in records)
    return [record[:-1] for record in records]


def assert_content_free(paths):
    for path in paths:
        if path.is_file():
            assert b"canary" not in path.read_bytes(), path.name


def selected_views(f):
    sessions = scoped_items(f, "/v1/agent-sessions")
    return {
        session["session_id"]: scoped_items(
            f, "/v1/agent-sessions/" + session["session_id"] + "/observations"
        )
        for session in sessions
        if session["agent"] == "codex-cli"
    }


def assert_selected_view(rows):
    assert len(rows) == 6
    assert all(
        row["source_profile"] == PROFILE
        and row["agent_version"] == "0.174.0"
        and row["channel"] == "transcript"
        and row["assessment_status"] == "not_assessed"
        and row["received_at"].endswith("Z")
        and "fixture_profile" not in row
        for row in rows
    )
    start = next(row for row in rows if row["kind"] == "session.start")
    assert start["source_at"] == "2026-12-08T12:34:56Z"
    prompt = next(row for row in rows if row["kind"] == "prompt")
    assert prompt["source_at"] == "2026-12-08T12:35:01Z"
    assert prompt["provenance"]["record_origin"] == "native"
    call = next(row for row in rows if row["kind"] == "tool.call")
    result = next(
        row for row in rows if row["kind"] == "tool.result" and not row["gaps"]
    )
    orphan = next(row for row in rows if row["gaps"] == ["missing_tool_call"])
    sensor = next(row for row in rows if row["kind"] == "sensor")
    assert call["tool_name"] == result["tool_name"] == "exec_command"
    assert call["source_at"] is result["source_at"] is None
    correlation = call["tool_call_correlation"]
    assert len(correlation) == 64 and correlation == result["tool_call_correlation"]
    assert all(
        row["tool_call_correlation"] is None for row in (start, prompt, orphan, sensor)
    )
    assert sensor["gaps"] == ["unsupported_content"]
    assert "canary" not in json.dumps(rows)
    return correlation


def test_installed_mixed_fifo_lost_receipt_replay_and_source_copy(fleet):
    f = fleet
    device = f.enrol()
    f.approve(device)
    fixture(f)
    hooks = f.root / "sources/claude-hooks.json"
    original_hooks = json.loads(hooks.read_bytes())

    path = f.root / "codex-selection-path-canary.jsonl"
    path.write_bytes(ROLLOUT)
    source = select(f, path)
    assert select(f, path, replayed=True) == source
    previous = hooks.with_suffix(".old")
    hooks.rename(previous)
    hooks.write_text(json.dumps([original_hooks[0]]))
    previous.unlink()
    f.call("fixture", "A", "--fixture-dir", str(hooks.parent), "--independent", "hook")
    assert local_status(f)["heartbeat"]["pending"] == 18
    assert not (f.root / "collection-wire.jsonl").exists()
    assert_content_free((f.root / "A/queue").iterdir())

    ship(f, 11)
    (f.root / "wire-refusal").write_text("503")
    assert_refused(f.call("ship", "A", success=False), "retry_later", status=75)
    assert f.sql("select high_water from collector_progress") == [(11,)]
    assert local_status(f)["heartbeat"]["pending"] == 7
    (f.root / "wire-refusal").unlink()

    # The real Server commits before the transport drops the reply. Another
    # installed invocation replays the same rows and receives duplicate receipts.
    (f.root / "drop").touch()
    assert_refused(f.call("ship", "A", success=False), "offline", status=75)
    assert f.sql("select high_water from collector_progress") == [(17,)]
    assert local_status(f)["heartbeat"]["pending"] == 7
    committed = f.sql(
        "select event_id, source_key from agent_observations order by event_id"
    )
    ship(f, 6)
    assert (
        f.sql("select event_id, source_key from agent_observations order by event_id")
        == committed
    )
    assert [route[-1] for route in f.routes() if route[2] == V2] == [["duplicate"] * 6]
    ship(f, 1)
    assert f.sql("select high_water from collector_progress") == [(18,)]
    assert f.sql("select ordinal from collector_outcomes order by ordinal") == [
        (n,) for n in range(1, 19)
    ]
    assert local_status(f)["heartbeat"]["pending"] == 0
    captured = wire_audit(f)
    assert [(p, v, rows) for p, v, rows, _ in captured] == [
        (V1, 1, list(range(1, 12))),
        (HEARTBEAT, 1, []),
        (V2, 2, list(range(12, 18))),
        (V2, 2, list(range(12, 18))),
        (V2, 2, list(range(12, 18))),
        (HEARTBEAT, 1, []),
        (V1, 1, [18]),
        (HEARTBEAT, 1, []),
    ]
    assert captured[2] == captured[3] == captured[4]
    health = json.loads(f.sql("select heartbeat_json from collector_progress")[0][0])
    assert health["version"] == 1 and health["pending"] == 0

    views = selected_views(f)
    ((session_id, rows),) = views.items()
    first_correlation = assert_selected_view(rows)
    access = json.loads((f.root / "A/credentials.json").read_bytes())["access"]
    assert (
        f.request("GET", f"/v1/agent-sessions/{session_id}/observations", access)[0]
        == 403
    )
    scoped = scoped_items(f, "/v1/agent-sessions")
    legacy = next(session for session in scoped if session["agent"] == "claude-code")
    legacy_rows = scoped_items(
        f, f"/v1/agent-sessions/{legacy['session_id']}/observations"
    )
    assert all(
        row["fixture_profile"] == "claude-fixture-v1"
        and row["agent_version"] == "unknown"
        and "source_profile" not in row
        for row in legacy_rows
    )

    assert select(f, path, replayed=True) == source
    copy = f.root / "copied-selection-canary.jsonl"
    copy.write_bytes(ROLLOUT)
    assert_refused(import_session(f, copy), "source_changed")
    assert select(f, copy, independent=True) != source
    ship(f, 6)
    assert f.sql("select high_water from collector_progress") == [(24,)]
    views = selected_views(f)
    assert (
        len(views) == 2
        and assert_selected_view(views.pop(session_id)) == first_correlation
    )
    assert assert_selected_view(next(iter(views.values()))) != first_correlation
    path.write_bytes(ROLLOUT + snapshot(PROMPT))
    assert_refused(import_session(f, path, independent=True), "source_changed")
    assert local_status(f)["heartbeat"]["pending"] == 0

    assert_content_free((f.root / "A").rglob("*"))
    assert_content_free(f.root.glob("fixture.db*"))
    assert_content_free([f.root / "server.stdout", f.root / "server.stderr"])
    assert V2.encode() in (f.root / "server.stdout").read_bytes()
    wire_audit(f)
    assert not (f.root / "response-content-seen").exists()
    assert not (f.root / "classifier-called").exists()
    for table in (
        "interactions",
        "interaction_contents",
        "vaults",
        "activity_log",
        "native_prompt_observations",
        "native_prompt_decisions",
        "native_prompt_assessments",
        "native_prompt_deliveries",
    ):
        assert f.sql(f"select count(*) from {table}") == [(0,)]


@pytest.mark.parametrize(
    "status, code, resume",
    [
        (302, "redirect_refused", ()),
        (404, "request_refused", ()),
        (422, "contract_mismatch", ("--resume-contract",)),
    ],
)
def test_installed_receiver_refusal_holds_v2_rows_without_fallback(
    fleet, status, code, resume
):
    f = fleet
    f.approve(f.enrol())
    path = f.root / "selected.jsonl"
    path.write_bytes(ROLLOUT)
    select(f, path)
    fault = f.root / "wire-refusal"
    fault.write_text(str(status))
    arrivals = f.root / "arrivals.jsonl"
    before = arrivals.read_text().splitlines()
    assert_refused(f.call("ship", "A", success=False), code)
    new = arrivals.read_text().splitlines()[len(before) :]
    assert [json.loads(arrival)[1:] for arrival in new] == [["POST", V2]]
    assert f.sql("select count(*) from agent_observations") == [(0,)]
    assert local_status(f)["heartbeat"]["pending"] == 6
    fault.unlink()
    if resume:
        assert_refused(f.call("ship", "A", success=False), code)
    ship(f, 6, *resume)
    sent, repeated, heartbeat = wire_audit(f)
    assert sent == repeated and sent[:3] == [V2, 2, list(range(1, 7))]
    assert heartbeat[:3] == [HEARTBEAT, 1, []]


def test_released_receiver_scope_hold_resumes_same_enrollment_and_v1_suffix(fleet):
    f = fleet
    device = f.enrol()
    f.approve(device)
    path = f.root / "selected.jsonl"
    path.write_bytes(ROLLOUT)
    select(f, path)
    fixture(f)
    old_routes = f.root / "pre-v2-collector-routes"
    old_routes.touch()
    assert_refused(f.call("ship", "A", success=False), "contract_mismatch")
    before = local_status(f)
    assert before["status"] == "active" and before["heartbeat"]["pending"] == 17
    assert f.sql("select count(*) from agent_observations") == [(0,)]
    assert f.routes()[-1][2:4] == [V2, 403]
    old_routes.unlink()
    # Each CLI call opens a fresh process and the original on-disk queue.
    assert_refused(f.call("ship", "A", success=False), "contract_mismatch")
    f.call("refresh", "A")
    ship(f, 6, "--resume-contract")
    ship(f, 11)
    rejected, accepted, first_health, suffix, last_health = wire_audit(f)
    assert rejected == accepted and accepted[:3] == [V2, 2, list(range(1, 7))]
    assert suffix[:3] == [V1, 1, list(range(7, 18))]
    assert first_health[0] == last_health[0] == HEARTBEAT
    assert local_status(f)["heartbeat"]["pending"] == 0
    assert f.sql("select device_id, high_water from collector_progress") == [
        (device["device_id"], 17)
    ]


@pytest.mark.parametrize(
    "body",
    [
        b'{"detail":"Collector write endpoint required"',  # truncated
        b'{"detail":"Collector write endpoint required","extra":true}',  # oversized
        b'{"detail":"Collector write permission denied"}',
    ],
)
def test_other_v2_forbidden_replies_suspend_even_after_contract_resume(fleet, body):
    f = fleet
    f.approve(f.enrol())
    path = f.root / "selected.jsonl"
    path.write_bytes(ROLLOUT)
    select(f, path)
    (f.root / "403-body").write_bytes(body)
    (f.root / "wire-refusal").write_text("403")
    assert_refused(f.call("ship", "A", success=False), "scope_denied")
    assert local_status(f)["status"] == "scope_denied"
    before = (f.root / "arrivals.jsonl").read_bytes()
    assert_refused(
        f.call("ship", "A", "--resume-contract", success=False), "scope_denied"
    )
    assert (f.root / "arrivals.jsonl").read_bytes() == before
    assert local_status(f)["heartbeat"]["pending"] == 6


def test_installed_mismatched_receipt_version_does_not_ack_committed_rows(fleet):
    f = fleet
    f.approve(f.enrol())
    path = f.root / "selected.jsonl"
    path.write_bytes(ROLLOUT)
    select(f, path)
    fault = f.root / "wrong-receipt-version"
    fault.touch()
    assert_refused(f.call("ship", "A", success=False), "invalid_receipt")
    assert local_status(f)["heartbeat"]["pending"] == 6
    assert f.sql("select high_water from collector_progress") == [(6,)]
    fault.unlink()
    ship(f, 6)
    assert [route[-1] for route in f.routes() if route[2] == V2] == [
        ["accepted"] * 6,
        ["duplicate"] * 6,
    ]
    assert f.sql("select count(*) from agent_observations") == [(6,)]


def test_installed_selected_state_is_scoped_and_erased_by_offboard_and_recovery(fleet):
    f = fleet
    device = f.enrol()
    f.approve(device)
    path = f.root / "selected.jsonl"
    path.write_bytes(ROLLOUT)
    old_source = select(f, path)
    ship(f, 6)
    ((old_session, old_rows),) = selected_views(f).items()
    old_correlation = assert_selected_view(old_rows)
    old_access = json.loads((f.root / "A/credentials.json").read_bytes())["access"]
    device_url = "/v1/devices/" + device["device_id"]
    assert f.request("PATCH", device_url, f.admin, {"status": "revoked"})[0] == 200
    assert_refused(f.call("refresh", "A", success=False), "device_revoked")
    assert_refused(import_session(f, path), "device_revoked")
    assert f.request("POST", V2, old_access, {})[0] in (401, 403)
    assert_refused(
        f.call(
            "offboard", "A", "--device-id", device["installation_id"], success=False
        ),
        "owner_mismatch",
    )
    f.call("offboard", "A", "--device-id", device["device_id"])
    assert {entry.name for entry in (f.root / "A").iterdir()} == {"credential.lock"}

    status, recovery = f.request("POST", device_url + "/authorise-recovery", f.admin)
    assert status == 200
    replacement = json.loads(
        f.call(
            "recover",
            "B",
            "--origin",
            f.origin,
            "--installation-id",
            device["installation_id"],
            secrets=(
                ("--registration-fd", f.register()),
                ("--recovery-fd", recovery["recovery_secret"]),
            ),
        ).stdout
    )
    assert replacement["device_id"] != device["device_id"]
    assert (
        f.request("GET", f"/v1/agent-sessions/{old_session}/observations", f.admin)[0]
        == 404
    )
    for table in (
        "agent_sessions",
        "agent_observations",
        "collector_outcomes",
        "collector_progress",
    ):
        assert f.sql(f"select count(*) from {table}") == [(0,)]
    assert_refused(import_session(f, state="B"), "device_pending", status=3)
    f.approve(replacement)
    assert select(f, path, state="B") != old_source
    ship(f, 6, state="B")
    assert f.sql("select device_id, high_water from collector_progress") == [
        (replacement["device_id"], 6)
    ]
    ((session, rows),) = selected_views(f).items()
    assert session != old_session and assert_selected_view(rows) != old_correlation
