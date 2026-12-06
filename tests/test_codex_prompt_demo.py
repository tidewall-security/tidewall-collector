from contextlib import ExitStack
import json
import os
import subprocess
import tempfile
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import codex_prompt_demo as demo


def trace():
    run = {"id": "run", "eventName": "userPromptSubmit"}
    binding = {"threadId": "thread", "turnId": "turn"}
    return [
        {"method": "hook/started", "params": {**binding, "run": run}},
        {
            "method": "hook/completed",
            "params": {
                **binding,
                "run": {
                    **run,
                    "status": "blocked",
                    "entries": [
                        {"kind": "feedback", "text": "Blocked by Tidewall policy"}
                    ],
                },
            },
        },
        {
            "method": "turn/completed",
            "params": {
                "threadId": "thread",
                "turn": {"id": "turn", "status": "completed"},
            },
        },
    ]


def witness():
    return {
        "session_id": "thread",
        "turn_id": "turn",
        "cwd_match": True,
        "event": "UserPromptSubmit",
        "stdout": "stdout_flushed",
        "guard": False,
    }


def verify(events, seen, requests=0, marker=False):
    return demo.verify_denial(
        events, seen, "thread", "turn", demo.BLOCK_REASON, requests, marker
    )


def test_correlated_native_block():
    proof = verify(trace(), witness())
    assert proof["native_ack_blocked"] and proof["tool_count"] == 0


@pytest.mark.parametrize(
    "fault",
    [
        "thread",
        "turn",
        "run",
        "reason",
        "ack",
        "witness",
        "tool",
        "request",
        "marker",
        "bootstrap",
        "order",
    ],
)
def test_native_block_rejects_incomplete_or_mixed_evidence(fault):
    events, seen = trace(), witness()
    completion = events[1]["params"]
    if fault == "thread":
        completion["threadId"] = "someone-else"
    elif fault == "turn":
        completion["turnId"] = "other-turn"
    elif fault == "run":
        completion["run"]["id"] = "different-run"
    elif fault == "reason":
        completion["run"]["entries"][0]["text"] += "!"
    elif fault == "ack":
        del events[1]
    elif fault == "witness":
        seen = None
    elif fault == "tool":
        events.insert(
            2,
            {
                "method": "item/started",
                "params": {
                    "threadId": "thread",
                    "turnId": "turn",
                    "item": {"type": "commandExecution"},
                },
            },
        )
    elif fault == "bootstrap":
        seen["guard"] = True
    elif fault == "order":
        events.insert(0, events.pop(1))
    with pytest.raises(demo.QualificationError):
        verify(events, seen, requests=int(fault == "request"), marker=fault == "marker")


def test_inventory_refuses_an_unselected_source(tmp_path):
    hooks = tmp_path / "hooks.json"
    hooks.touch()
    entry = {
        "eventName": "userPromptSubmit",
        "sourcePath": str(hooks),
        "key": "test",
        "currentHash": "sha256:test",
        "trustStatus": "untrusted",
    }
    result = {"data": [{"hooks": [entry], "errors": []}]}
    assert demo.hook_inventory(result, hooks, {"userPromptSubmit"}, "untrusted")
    result["data"][0]["hooks"].append(
        {**entry, "sourcePath": str(tmp_path / "other.json")}
    )
    with pytest.raises(demo.QualificationError):
        demo.hook_inventory(result, hooks, {"userPromptSubmit"}, "untrusted")


def test_capture_rejects_a_grant_for_another_session():
    grant = {"grant_id": "grant", "grant_generation": 1}
    active = {
        "session": "other-session",
        "grant": "grant",
        "grant_generation": 1,
        "capture": True,
        "generation": "generation",
        "revision": "capture",
    }
    with pytest.raises(demo.QualificationError):
        demo.verify_capture(
            active, "metadata-session", grant, "generation", "bootstrap"
        )


@pytest.mark.parametrize("behavior", ["eof", "timeout"])
def test_failed_initialize_reaps_child(tmp_path, behavior):
    import os

    child = (
        "import os,pathlib,sys,time;"
        "sys.stdin.readline();"
        "pathlib.Path('child.pid').write_text(str(os.getpid()));"
    )
    if behavior == "timeout":
        # A pipeful of stderr must be drained without obscuring the RPC deadline.
        child += "sys.stderr.write('x' * (1 << 18));sys.stderr.flush();time.sleep(60);"
    else:
        child += "sys.stdout.close();"
    with pytest.raises(demo.QualificationError, match=f"native_rpc_{behavior}"):
        demo.NativeClient(
            [sys.executable, "-c", child],
            tmp_path,
            {"PATH": "/usr/bin:/bin"},
            timeout=0.5,
        )
    pid = int((tmp_path / "child.pid").read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"not JSON",
        b'{"tool_name":"apply_patch"}',
        b'{"tool_name":"Bash","tool_input":{"command":"/usr/bin/touch accepted.marker"}}',
        b'{"tool_name":"Bash","tool_input":{"shell":"/usr/bin/osascript","login":false}}',
    ],
)
def test_pretool_denies_every_input(tmp_path, payload):
    result = subprocess.run(
        [sys.executable, demo.__file__, "tool"],
        cwd=tmp_path,
        input=payload,
        capture_output=True,
        check=True,
        timeout=5,
    )
    assert json.loads(result.stdout) == {
        "decision": "block",
        "reason": "Tools disabled for Tidewall qualification",
    }
    assert list(tmp_path.iterdir()) == []


def test_both_native_handlers_fail_closed(tmp_path):
    hooks = demo.hook_definitions(tmp_path / "settings.json")
    assert set(hooks) == {"UserPromptSubmit", "PreToolUse"}
    for groups in hooks.values():
        (handler,) = groups[0]["hooks"]
        assert handler["onFailure"] == "block"
        assert not handler.get("async")


FALLBACK = "UserPromptSubmit hook failed. This hook is configured to block continuation on failure."


def test_fallback_diagnostic_cannot_substitute_for_policy_reason():
    events = trace()
    events[1]["params"]["run"]["entries"][0]["text"] = FALLBACK
    with pytest.raises(demo.QualificationError, match="native_feedback_mismatch"):
        verify(events, witness())


def allowed_trace():
    events, seen = trace(), witness()
    seen["stdout"] = "allow_no_output"
    events[1]["params"]["run"].update(status="completed", entries=[])
    binding = {"threadId": "thread", "turnId": "turn"}
    events[2:2] = [
        {
            "method": "item/completed",
            "params": {
                **binding,
                "item": {"type": "agentMessage", "text": "TIDEWALL_ALLOWED"},
            },
        },
        {
            "method": "thread/tokenUsage/updated",
            "params": {**binding, "tokenUsage": {"total": {"totalTokens": 15}}},
        },
    ]
    return events, seen


def test_admission_requires_correlated_exact_text_reply():
    events, seen = allowed_trace()
    assert demo.verify_allow(events, seen, "thread", "turn")["exact_text_reply"]


@pytest.mark.parametrize(
    "fault", ["reply", "foreign", "tool", "tool_hook", "before_ack"]
)
def test_text_only_admission_rejects_other_effects(fault):
    events, seen = allowed_trace()
    reply = events[2]
    if fault == "reply":
        reply["params"]["item"]["text"] += "\n"
    elif fault == "foreign":
        reply["params"]["turnId"] = "foreign"
    elif fault == "tool":
        events.insert(2, {"method": "item/commandExecution/outputDelta", "params": {}})
    elif fault == "tool_hook":
        events.insert(
            2,
            {"method": "hook/started", "params": {"run": {"eventName": "preToolUse"}}},
        )
    elif fault == "before_ack":
        events.insert(1, events.pop(2))
    with pytest.raises(demo.QualificationError):
        demo.verify_allow(events, seen, "thread", "turn")


def test_live_bootstrap_does_not_claim_an_unmeasured_http_count():
    events, seen = trace(), witness()
    seen.update(guard=True, stdout="allow_no_output")
    events[1]["params"]["run"]["entries"][0]["text"] = demo.BOOT_REASON
    assert (
        demo.verify_denial(
            events, seen, "thread", "turn", demo.BOOT_REASON, None, False
        )["local_http_requests"]
        is None
    )
    with pytest.raises(demo.QualificationError):
        demo.verify_denial(events, seen, "thread", "turn", demo.BOOT_REASON, 1, False)
    with pytest.raises(demo.QualificationError):
        demo.verify_denial(
            trace(), witness(), "thread", "turn", demo.BLOCK_REASON, None, False
        )


@pytest.mark.skipif(
    os.environ.get("TIDEWALL_CODEX_NATIVE_TEST") != "1",
    reason="requires native Codex and local bind access",
)
def test_native_handler_failure_blocks_before_http_without_policy_credit():
    with tempfile.TemporaryDirectory(
        prefix="twco-failure-", dir="/private/tmp"
    ) as directory:
        root = Path(directory)
        work = root / "work"
        work.mkdir()
        demo.verify_binary(demo.BINARY, root)
        with ExitStack() as stack:
            observer = stack.enter_context(demo.loopback_observer())
            # The configured callback must fail before stdout or a witness.
            client, _ = demo.configure_client(
                stack, demo.BINARY, root, work, root / "missing.json", observer, None
            )
            start = client.call(
                "thread/start",
                {
                    "cwd": str(work),
                    "ephemeral": True,
                    "approvalPolicy": "never",
                    "sandbox": "read-only",
                },
            )
            assert start["modelProvider"] == "local-observer"
            demo.verify_bundled_skills(root / "config" / "skills")
            thread = start["thread"]["id"]
            turn, events = client.turn(thread, "Synthetic failure guard check")
            (started,) = [
                event["params"] for event in events if event["method"] == "hook/started"
            ]
            (completed,) = [
                event["params"]
                for event in events
                if event["method"] == "hook/completed"
            ]
            (finished,) = [
                event["params"]
                for event in events
                if event["method"] == "turn/completed"
            ]
            assert (
                started["threadId"]
                == completed["threadId"]
                == finished["threadId"]
                == thread
            )
            assert (
                started["turnId"]
                == completed["turnId"]
                == finished["turn"]["id"]
                == turn
            )
            assert started["run"]["id"] == completed["run"]["id"]
            assert completed["run"]["eventName"] == "userPromptSubmit"
            assert completed["run"]["status"] == "blocked"
            assert finished["turn"]["status"] == "completed"
            assert any(
                entry["text"] == FALLBACK for entry in completed["run"]["entries"]
            )
            assert not (work / demo.MARKER).exists()
            assert observer.request_count == 0
            assert all(
                event["params"]["item"]["type"] == "userMessage"
                for event in events
                if event["method"] in {"item/started", "item/completed"}
            )
            with pytest.raises(demo.QualificationError):
                demo.verify_denial(
                    events, None, thread, turn, demo.BLOCK_REASON, 0, False
                )


@pytest.fixture
def native_auth_context(tmp_path):
    context = tmp_path / "isolated-auth"
    context.mkdir(mode=0o700)
    config = context / "config"
    config.mkdir(mode=0o700)
    (context / "home").mkdir(mode=0o700)
    (config / "auth.json").touch(mode=0o600)
    (config / "log").mkdir(mode=0o755)
    (config / "tmp").mkdir(mode=0o755)
    return context


def test_native_login_empty_lock_files_are_accepted(native_auth_context):
    config = native_auth_context / "config"
    (config / "auth.lock").touch(mode=0o644)
    (config / "auth.json.lock").touch(mode=0o600)
    assert demo.verify_auth_context(native_auth_context) == config


@pytest.mark.parametrize(
    "entry, kind",
    [
        ("auth.lock", "symlink"),
        ("auth.json.lock", "directory"),
        ("auth.lock", "nonempty"),
        ("auth.json.lock", "writable"),
        ("hooks.json", "unknown"),
        ("config.toml", "unknown"),
        ("log", "symlink"),
    ],
)
def test_auth_preflight_rejects_unsafe_entries(native_auth_context, entry, kind):
    path = native_auth_context / "config" / entry
    if kind == "symlink":
        if path.is_dir():
            path.rmdir()
        path.symlink_to(native_auth_context / "config" / "auth.json")
    elif kind == "directory":
        path.mkdir()
    elif kind == "nonempty":
        path.write_bytes(b"not an empty lock")
    else:
        path.touch()
        if kind == "writable":
            path.chmod(0o666)
    with pytest.raises(demo.QualificationError, match="unexpected_auth_context_state"):
        demo.verify_auth_context(native_auth_context)


def test_native_runtime_artifacts_allow_reusing_isolated_auth(native_auth_context):
    config = native_auth_context / "config"
    for entry in (
        "state_5.sqlite",
        "memories_1.sqlite",
        "queue_1.sqlite",
        "goals_1.sqlite",
        "logs_2.sqlite",
    ):
        for suffix in ("", "-wal", "-shm"):
            (config / (entry + suffix)).touch(mode=0o600)
    (config / "installation_id").write_bytes(b"x" * 36)
    migration = config / ".sandbox_migration"
    migration.write_bytes(b"x" * 3)
    migration.chmod(0o600)
    assert demo.verify_auth_context(native_auth_context) == config


@pytest.mark.parametrize(
    "entry, kind",
    [
        ("unrecognized_1.sqlite", "regular"),
        ("memories_1.sqlite-wal", "symlink"),
        ("queue_1.sqlite", "directory"),
        ("logs_2.sqlite", "public-write"),
        ("installation_id", "short"),
        (".sandbox_migration", "short"),
        ("skills", "symlink"),
    ],
)
def test_auth_context_rejects_unexpected_runtime_artifacts(
    native_auth_context, entry, kind
):
    path = native_auth_context / "config" / entry
    if kind == "symlink":
        path.symlink_to(native_auth_context / "config" / "auth.json")
    elif kind == "directory":
        path.mkdir()
    else:
        path.touch(mode=0o600)
        if kind == "public-write":
            path.chmod(0o666)
    with pytest.raises(demo.QualificationError, match="unexpected_auth_context_state"):
        demo.verify_auth_context(native_auth_context)


@pytest.mark.parametrize(
    "fault", [None, "user-skill", "nested-symlink", "nested-writable", "changed-bytes"]
)
def test_only_pristine_bundled_skill_tree_is_accepted(
    native_auth_context, monkeypatch, fault
):
    import hashlib

    skills = native_auth_context / "config" / "skills"
    system = skills / ".system"
    system.mkdir(parents=True)
    sample = system / "review-agent"
    sample.mkdir()
    body = sample / "SKILL.md"
    body.write_bytes(b"synthetic bundled test content")
    # Use a tiny bundle fixture; the actual native test exercises the pinned release tree.
    records = [
        [".system", None],
        [".system/review-agent", None],
        [
            ".system/review-agent/SKILL.md",
            hashlib.sha256(body.read_bytes()).hexdigest(),
        ],
    ]
    monkeypatch.setattr(
        demo,
        "BUNDLED_SKILLS_SHA",
        hashlib.sha256(json.dumps(records, separators=(",", ":")).encode()).hexdigest(),
        raising=False,
    )
    if fault == "user-skill":
        (skills / "extra").mkdir()
    elif fault == "nested-symlink":
        body.unlink()
        body.symlink_to(native_auth_context / "config" / "auth.json")
    elif fault == "nested-writable":
        body.chmod(0o666)
    elif fault == "changed-bytes":
        body.write_bytes(b"changed")
    if fault is None:
        assert (
            demo.verify_auth_context(native_auth_context)
            == native_auth_context / "config"
        )
    else:
        with pytest.raises(
            demo.QualificationError, match="unexpected_auth_context_state"
        ):
            demo.verify_auth_context(native_auth_context)


@pytest.mark.parametrize(
    "entry", ["memories_1.sqlite", "queue_1.sqlite-wal", "goals_1.sqlite-shm"]
)
def test_auth_preflight_rejects_linked_database_files(native_auth_context, entry):
    external = native_auth_context.parent / "unrelated-file"
    external.touch(mode=0o600)
    owned_entry = native_auth_context / "config" / entry
    os.link(external, owned_entry)
    with pytest.raises(demo.QualificationError, match="unexpected_auth_context_state"):
        demo.verify_auth_context(native_auth_context)
