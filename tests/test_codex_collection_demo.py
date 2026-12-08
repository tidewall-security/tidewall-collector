"""Scripted qualification checks independent of native Codex or a model."""

import json
from pathlib import Path
import sys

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
    with pytest.raises(demo.QualificationError):
        demo.selected_rollout(tmp_path, str(rollout))
    rollout.unlink()
    rollout.touch()
    with pytest.raises(demo.QualificationError):
        demo.selected_rollout(tmp_path, str(other))
    assert demo.selected_rollout(tmp_path, str(rollout)) == rollout


def test_loopback_provider_closes_on_fixture_error():
    with pytest.raises(ValueError):
        with demo.provider("fixture") as server:
            assert server.socket.fileno() >= 0
            raise ValueError("simulated fixture failure")
    assert server.socket.fileno() == -1
