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
    "fault",
    [
        "another_tool",
        "shell_expansion",
        "cwd",
        "login",
        "escalation",
        "preexisting_marker",
        "bootstrap",
    ],
)
def test_live_whitelist_rejects_unexpected_tool(tmp_path, fault):
    settings = {"work": str(tmp_path), "control": "benign"}
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "cwd": str(tmp_path),
        "tool_input": {"command": demo.COMMAND, "login": False},
    }
    assert demo.check_tool(event, settings)
    if fault == "another_tool":
        event["tool_name"] = "apply_patch"
    if fault == "shell_expansion":
        event["tool_input"]["command"] += " && /usr/bin/env"
    if fault == "cwd":
        event["tool_input"]["workdir"] = str(tmp_path.parent)
    if fault == "login":
        event["tool_input"]["login"] = True
    if fault == "escalation":
        event["tool_input"]["sandbox_permissions"] = "require_escalated"
    if fault == "preexisting_marker":
        (tmp_path / demo.MARKER).symlink_to(tmp_path / "missing")
    if fault == "bootstrap":
        settings["control"] = "bootstrap"
    assert not demo.check_tool(event, settings)


@pytest.mark.parametrize(
    "command_line, expected",
    [
        ("/usr/bin/touch accepted.marker", True),
        ("/bin/zsh -c '/usr/bin/touch accepted.marker'", True),
        ("/bin/zsh -lc '/usr/bin/touch accepted.marker'", False),
        ("/bin/zsh -c '/usr/bin/touch accepted.marker; /usr/bin/env'", False),
        ("/usr/bin/touch unrelated.marker", False),
    ],
)
def test_completed_command_is_exact_and_nonlogin(command_line, expected):
    assert demo.exact_nonlogin_command(command_line) is expected
