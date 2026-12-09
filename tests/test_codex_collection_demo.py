"""Scripted qualification checks independent of native Codex or a model."""

from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import codex_collection_demo as demo


def test_scripted_responses_require_advertised_fixture_and_its_real_output():
    request = {
        "stream": True,
        "model": demo.MODEL,
        "tools": [
            {"type": "function", "name": demo.TOOL, "parameters": {"properties": {}}}
        ],
    }
    call = demo.scripted_item(1, request, "private-canary")
    assert call["name"] == demo.TOOL and json.loads(call["arguments"]) == {}
    events = demo.frames(1, call).split(b"\n\n")
    assert [json.loads(e.split(b"\ndata: ")[1])["type"] for e in events if e] == [
        "response.created",
        "response.output_item.done",
        "response.completed",
    ]
    output = {
        "type": "function_call_output",
        "call_id": demo.CALL,
        "output": "private-canary",
    }
    request["input"] = [output]
    assert (
        demo.scripted_item(2, request, "private-canary")["content"][0]["text"]
        == demo.FINAL
    )
    for fault in ({"call_id": "foreign"}, {"output": "unrelated"}):
        with pytest.raises(demo.QualificationError):
            demo.scripted_item(
                2, dict(request, input=[output | fault]), "private-canary"
            )
    with pytest.raises(demo.QualificationError):
        demo.scripted_item(3, request, "private-canary")


def test_fixture_and_rollout_are_confined_to_generated_paths(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    other = tmp_path / "other"
    other.write_text("private-canary")
    fixture = work / demo.FILE
    fixture.symlink_to(other)
    with pytest.raises(OSError):
        demo.fixture_output(work, "private-canary")
    fixture.unlink()
    fixture.hardlink_to(other)
    with pytest.raises(demo.QualificationError):
        demo.fixture_output(work, "private-canary")
    fixture.unlink()
    fixture.write_text("private-canary")
    assert demo.fixture_output(work, "private-canary") == "private-canary"
    date = tmp_path / "sessions/2026/12/08"
    date.mkdir(parents=True)
    rollout = date / "rollout-fixture.jsonl"
    rollout.symlink_to(other)
    with pytest.raises(OSError), demo.selected_rollout(tmp_path, str(rollout)):
        pytest.fail("opened a symlink")
    rollout.unlink()
    rollout.write_text("opened at selection")
    with (
        pytest.raises(demo.QualificationError),
        demo.selected_rollout(tmp_path, str(other)),
    ):
        pytest.fail("selected outside fixture")
    with demo.selected_rollout(tmp_path, str(rollout)) as source:
        rollout.rename(date / "previous")
        rollout.write_text("replacement")
        assert source.read() == b"opened at selection"
    assert source.closed


@pytest.mark.parametrize("symlink_index", [0, 2])
def test_reported_rollout_rejects_symlink_directories_without_outside_io(
    tmp_path, monkeypatch, symlink_index
):
    home = tmp_path / "codex"
    home.mkdir()
    parts = ["sessions", "2026", "12", "08"]
    link = home.joinpath(*parts[: symlink_index + 1])
    link.parent.mkdir(parents=True, exist_ok=True)
    foreign = tmp_path / "foreign"
    leaf = foreign.joinpath(*parts[symlink_index + 1 :], "rollout-fixture.jsonl")
    leaf.parent.mkdir(parents=True)
    leaf.write_text("private")
    link.symlink_to(foreign, target_is_directory=True)
    path = home.joinpath(*parts, leaf.name)
    opened = []
    real_open = os.open

    def audited_open(name, flags, *args, **kwargs):
        opened.append(name)
        return real_open(name, flags, *args, **kwargs)

    def forbidden(*args, **kwargs):
        pytest.fail("directory enumeration during source selection")

    monkeypatch.setattr(os, "scandir", forbidden)
    monkeypatch.setattr(os, "listdir", forbidden)
    monkeypatch.setattr(os, "open", audited_open)
    with pytest.raises(OSError), demo.selected_rollout(home, str(path)):
        pytest.fail("opened outside the fixture")
    assert opened[-1] == parts[symlink_index] and leaf.name not in opened
    opened.clear()
    escaped = str(home / "sessions") + "/../" + "/".join(parts + [leaf.name])
    with pytest.raises(demo.QualificationError), demo.selected_rollout(home, escaped):
        pytest.fail("opened path with parent traversal")
    assert opened == []


@pytest.mark.parametrize("good_digest", [False, True])
def test_only_guarded_codex_commands_after_digest_and_policy(
    tmp_path, monkeypatch, good_digest
):
    binary = tmp_path / "codex-bin"
    binary.write_bytes(b"synthetic executable")
    root = tmp_path / "owned"
    root.mkdir()
    steps = []
    envs = []
    monkeypatch.setattr(
        demo,
        "BINARY_SHA",
        hashlib.sha256(binary.read_bytes()).hexdigest() if good_digest else "0" * 64,
    )
    monkeypatch.setattr(
        demo,
        "provider",
        lambda _: nullcontext(SimpleNamespace(server_port=12345, token="synthetic")),
    )

    def policy(port, work, env):
        assert port == 12345 and work == root / "work"
        assert env["HOME"] == str(root / "home") and env["CODEX_HOME"] == str(
            root / "codex"
        )
        steps.append("guard")
        envs.append(env)
        return "fixture policy"

    def version(argv, *, env, cwd, **options):
        assert env is envs[0] and cwd == root / "work"
        assert argv == [demo.SANDBOX, "-p", "fixture policy", binary, "--version"]
        steps.append("version")
        return SimpleNamespace(returncode=0, stdout=b"codex-cli 0.174.0\n")

    class AppServerReached(Exception):
        pass

    def app(argv, work, env, canary):
        assert env is envs[0] and work == root / "work"
        assert argv == [
            demo.SANDBOX,
            "-p",
            "fixture policy",
            binary,
            "app-server",
            "--stdio",
        ]
        steps.append("app-server")
        raise AppServerReached

    monkeypatch.setattr(demo, "network_policy", policy)
    monkeypatch.setattr(demo.subprocess, "run", version)
    monkeypatch.setattr(demo, "FixtureClient", app)
    with pytest.raises(AppServerReached if good_digest else demo.QualificationError):
        demo.native_session(root, binary, "private-canary")
    assert steps == (["guard", "version", "app-server"] if good_digest else ["guard"])


def test_loopback_provider_closes_on_fixture_error():
    with pytest.raises(ValueError):
        with demo.provider("fixture") as server:
            assert server.socket.fileno() >= 0
            raise ValueError("simulated fixture failure")
    assert server.socket.fileno() == -1
