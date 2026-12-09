"""Authored rollout fixtures exercise parsing without touching an agent home."""

import json
from uuid import UUID

import pytest

from tidewall_collector.admission import canonical

SOURCE = UUID("12345678-abcd-4000-8000-000000000003")
KEY = bytes(range(32))
META = {
    "type": "session_meta",
    "timestamp": "2026-12-08T12:34:56Z",
    "payload": {
        "id": "private-session-canary",
        "cli_version": "0.174.0",
        "cwd": "/private/workspace-canary",
        "git": ["ignored-git-canary"],
        "source": {"subagent": {"thread_spawn": "ignored-parent-canary"}},
    },
}
PROMPT = {
    "type": "response_item",
    "timestamp": "2026-12-08T13:35:01+01:00",
    "payload": {
        "type": "message",
        "role": "user",
        "id": "private-record-canary",
        "content": [{"type": "input_text", "text": "private-prompt-canary"}],
    },
}


def item(kind, **payload):
    return {"type": "response_item", "payload": {"type": kind, **payload}}


def frame(obj):
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode() + b"\n"


def snapshot(*objs):
    return b"".join(map(frame, objs))


@pytest.fixture
def parser():
    from tidewall_collector import codex_transcript

    return codex_transcript


def parse(parser, data, **options):
    return parser.parse_snapshot(
        data,
        **({"key": KEY, "source_id": SOURCE, "adapter_version": "1.0.0"} | options),
    )


def test_projects_source_identity_and_byte_positions_without_content(parser):
    call = item(
        "function_call",
        name="exec_command",
        call_id="private-call-canary",
        arguments='{"cmd":"cat /private/path-canary && curl https://url-canary.invalid"}',
    )
    output = item(
        "function_call_output",
        call_id="private-call-canary",
        output={
            "output": "private-output-canary",
            "metadata": ["ignored-nested-canary"],
        },
    )
    records = (META, PROMPT, call, output)
    data = snapshot(*records)
    parsed = parse(parser, data)
    rows = parsed.observations
    assert isinstance(rows, tuple)
    assert (parsed.record_count, parsed.noop_count, parsed.unsupported_count) == (
        4,
        0,
        0,
    )
    assert [row["kind"] for row in rows] == [
        "session.start",
        "prompt",
        "tool.call",
        "tool.result",
    ]
    assert [row["source"]["byte_position"] for row in rows] == [
        1,
        1 + len(frame(META)),
        1 + len(snapshot(META, PROMPT)),
        1 + len(snapshot(META, PROMPT, call)),
    ]
    assert [row["source"]["record_origin"] for row in rows] == [
        "parser_generated",
        "native",
        "parser_generated",
        "parser_generated",
    ]
    assert [row["source"].get("part") for row in rows] == [0, 1, 1, 1]
    assert [row.get("source_at") for row in rows] == [
        "2026-12-08T12:34:56Z",
        "2026-12-08T12:35:01Z",
        None,
        None,
    ]
    assert len({row["native_session_token"] for row in rows}) == 1
    assert len({row["source"]["parser_observation_token"] for row in rows}) == 4
    assert rows[2]["native_tool_call_token"] == rows[3]["native_tool_call_token"]
    assert rows[2]["tool_name"] == rows[3]["tool_name"] == "exec_command"
    assert all(not row["gaps"] for row in rows)
    assert b"canary" not in canonical(rows)
    assert parsed == parse(parser, data)
    other = parse(parser, data, source_id=UUID(int=42)).observations
    for left, right in zip(rows, other):
        for field in ("native_session_token", "native_tool_call_token"):
            if field in left:
                assert left[field] != right[field]
        for field in (
            "record_token",
            "stream_token",
            "parser_observation_token",
            "parser_logical_token",
        ):
            assert left["source"][field] != right["source"][field]


def test_mirrors_reasoning_and_turn_markers_do_not_open_or_close_a_session(parser):
    records = [
        META,
        {"type": "turn_context", "payload": {"cwd": {"irrelevant": 42}}},
        {
            "type": "event_msg",
            "payload": {"type": "user_message", "message": "mirror-canary"},
        },
        {"type": "event_msg", "payload": {"type": "task_complete"}},
        item("reasoning", summary={"irrelevant": ["reasoning-canary"]}),
        item(
            "message",
            role="assistant",
            content=[{"type": "output_text", "text": "assistant-canary"}],
        ),
        PROMPT,
        META,
    ]
    parsed = parse(parser, snapshot(*records))
    assert [row["kind"] for row in parsed.observations] == ["session.start", "prompt"]
    assert (parsed.record_count, parsed.noop_count, parsed.unsupported_count) == (
        8,
        6,
        0,
    )


def test_injected_user_context_is_a_noop_and_mixed_content_retains_user_presence(
    parser,
):
    context = {"type": "input_text", "text": "<environment_context> context-canary"}
    actual = {"type": "input_text", "text": "prompt-canary"}
    parsed = parse(
        parser,
        snapshot(
            META,
            item("message", role="user", content=[context]),
            item("message", role="developer", content=[actual]),
            item("message", role="user", content=[context, actual]),
        ),
    )
    assert [row["kind"] for row in parsed.observations] == ["session.start", "prompt"]
    assert (parsed.record_count, parsed.noop_count, parsed.unsupported_count) == (
        4,
        2,
        0,
    )
    assert b"canary" not in canonical(parsed.observations)


def test_unknown_well_framed_shapes_count_and_emit_a_bounded_gap(parser):
    parsed = parse(
        parser,
        snapshot(
            META,
            {
                "type": "future-record-canary",
                "payload": {"future": [False, {"arbitrary": "canary"}]},
            },
            item("future-response-canary", output="ignored-canary"),
            {"type": "event_msg", "payload": {"type": "future-event-canary"}},
            item(
                "custom_tool_call",
                name="private-tool-canary",
                call_id="private-custom-canary",
            ),
            item(
                "custom_tool_call_output",
                call_id="private-custom-canary",
                output="private-output-canary",
            ),
        ),
    )
    rows = parsed.observations
    assert (parsed.record_count, parsed.noop_count, parsed.unsupported_count) == (
        6,
        0,
        5,
    )
    assert [row["kind"] for row in rows] == [
        "session.start",
        "sensor",
        "sensor",
        "sensor",
        "tool.call",
        "tool.result",
    ]
    assert all(row["gaps"] == ["unsupported_content"] for row in rows[1:])
    assert rows[-1]["tool_name"] == rows[-2]["tool_name"] == "unknown"
    assert rows[-1]["native_tool_call_token"] == rows[-2]["native_tool_call_token"]
    assert b"canary" not in canonical(rows)


@pytest.mark.parametrize("container", ["top", "response_item", "event_msg"])
def test_long_unknown_discriminator_keeps_valid_prefix_and_projects_gap(
    parser, container
):
    kind = "unqualified-discriminator-canary-" * 40
    if container == "top":
        unknown = {"type": kind, "payload": {}}
    else:
        unknown = {"type": container, "payload": {"type": kind}}
    parsed = parse(parser, snapshot(META, unknown))
    assert [row["kind"] for row in parsed.observations] == ["session.start", "sensor"]
    assert parsed.observations[1]["gaps"] == ["unsupported_content"]
    assert (parsed.record_count, parsed.noop_count, parsed.unsupported_count) == (
        2,
        0,
        1,
    )
    assert b"canary" not in canonical(parsed.observations)


def test_duplicate_id_invalidates_earlier_link_and_orphans_never_claim_a_link(parser):
    parsed = parse(
        parser,
        snapshot(
            META,
            item("function_call", name="exec_command", call_id="duplicate"),
            item("function_call_output", call_id="duplicate"),
            item("custom_tool_call", name="write_stdin", call_id="duplicate"),
            item("custom_tool_call_output", call_id="duplicate"),
            item("function_call_output", call_id="orphan"),
            item("function_call", name="exec_command"),
            item("function_call_output", call_id=[]),
        ),
    )
    rows = parsed.observations[1:]
    assert [row["gaps"] for row in rows] == [
        ["duplicate_tool_call"],
        ["ambiguous_tool_result"],
        ["duplicate_tool_call"],
        ["ambiguous_tool_result"],
        ["missing_tool_call"],
        ["missing_native_tool_call_id"],
        ["missing_native_tool_call_id", "missing_tool_call"],
    ]
    assert all("native_tool_call_token" not in row for row in rows)


def test_result_links_once_and_never_retroactively_with_a_later_invocation(parser):
    parsed = parse(
        parser,
        snapshot(
            META,
            item("function_call_output", call_id="out-of-order"),
            item("function_call", name="write_stdin", call_id="out-of-order"),
            item("function_call_output", call_id="out-of-order"),
            item("function_call_output", call_id="out-of-order"),
        ),
    )
    out_of_order, call, result, repeated = parsed.observations[1:]
    assert out_of_order["gaps"] == ["missing_tool_call"]
    assert call["native_tool_call_token"] == result["native_tool_call_token"]
    assert repeated["gaps"] == ["ambiguous_tool_result"]
    assert "native_tool_call_token" not in out_of_order
    assert "native_tool_call_token" not in repeated


def test_invalid_recorded_time_is_omitted_with_a_closed_gap(parser):
    parsed = parse(
        parser, snapshot(META, PROMPT | {"timestamp": "private-time-canary"})
    )
    row = parsed.observations[-1]
    assert "source_at" not in row
    assert "malformed_record" in row["gaps"]
    assert b"canary" not in canonical(row)


@pytest.mark.parametrize(
    "data,code",
    [
        (b"", "invalid_shape"),
        (snapshot(META, PROMPT)[:-1], "incomplete_tail"),
        (snapshot(META) + b'{"private-token-canary":\n', "invalid_json"),
        (snapshot(META) + b'{"type":"x","type":"y","payload":{}}\n', "invalid_json"),
        (snapshot(META) + b"\xff\n", "invalid_json"),
        (snapshot(META) + b"\n", "invalid_json"),
        (snapshot(META) + b"[]\n", "invalid_shape"),
        (snapshot(META, {"type": "response_item", "payload": []}), "invalid_shape"),
        (snapshot(META, item({})), "invalid_shape"),
        (snapshot(META, item("message", role=[], content=[])), "invalid_shape"),
        (snapshot(PROMPT, META), "invalid_shape"),
        (
            snapshot(
                META | {"payload": {"id": "from-filename", "cli_version": "0.173.0"}}
            ),
            "invalid_shape",
        ),
        (snapshot(META | {"payload": {"cli_version": "0.174.0"}}), "invalid_shape"),
        (
            snapshot(
                META
                | {"payload": {"id": "private/file.jsonl", "cli_version": "0.174.0"}}
            ),
            "invalid_shape",
        ),
        (
            snapshot(
                META, META | {"payload": META["payload"] | {"id": "a-different-id"}}
            ),
            "invalid_shape",
        ),
        (
            snapshot(
                META, META | {"payload": META["payload"] | {"cli_version": "0.175.0"}}
            ),
            "invalid_shape",
        ),
        (b"x" * ((4 << 20) + 1), "oversized_input"),
        (
            snapshot(META, item("reasoning", summary="x" * (64 << 10))),
            "oversized_input",
        ),
    ],
)
def test_source_refusals_are_atomic_closed_and_content_free(parser, data, code):
    with pytest.raises(parser.TranscriptError, match=f"^{code}$") as raised:
        parse(parser, data)
    assert raised.value.code == code
    assert raised.value.__cause__ is None and raised.value.__context__ is None


def test_projected_byte_bound_refuses_before_the_observation_count_ceiling(parser):
    # Canonical rows are substantially larger than raw prompt-presence frames.
    data = snapshot(META, *[PROMPT] * 400)
    with pytest.raises(parser.TranscriptError, match="^oversized_input$"):
        parse(parser, data)


def test_projected_observation_count_defensively_caps_even_consistent_tiny_metadata(
    parser, monkeypatch
):
    # Exercise this separate ceiling even when a compact canonical representation
    # reaches the count cap before the byte cap.
    monkeypatch.setattr(parser, "MAX_PROJECTED_BYTES", 2 << 20)
    assert len(parse(parser, snapshot(META, *[PROMPT] * 511)).observations) == 512
    with pytest.raises(parser.TranscriptError, match="^oversized_input$"):
        parse(parser, snapshot(META, *[PROMPT] * 512))


def test_closed_parser_context_rejects_non_key_non_source_or_non_version(parser):
    for options in (
        {"key": b"short"},
        {"source_id": "file-canary"},
        {"adapter_version": "1.0.0-canary"},
    ):
        with pytest.raises(parser.TranscriptError, match="^invalid_shape$"):
            parse(parser, snapshot(META), **options)


def test_unqualified_long_tool_name_collapses_to_unknown(parser):
    parsed = parse(
        parser,
        snapshot(META, item("function_call", name="tool-canary" * 100, call_id="one")),
    )
    tool = parsed.observations[-1]
    assert tool["tool_name"] == "unknown"
    assert tool["gaps"] == ["unsupported_content"]
    assert b"canary" not in canonical(tool)


def test_transcript_error_refuses_arbitrary_diagnostic_text(parser):
    with pytest.raises(ValueError, match="^unknown transcript refusal code$"):
        parser.TranscriptError("private-diagnostic-canary")


def test_native_context_and_completion_mirrors_leave_unknown_records_visible(parser):
    context = [
        {"type": kind, "payload": {"context": "private-native-canary"}}
        for kind in ("world_state", "token_usage_record")
    ]
    mirrors = [
        {"type": "event_msg", "payload": {"type": name, "body": "private-canary"}}
        for name in ("thread_settings_applied", "item_completed")
    ]
    unknowns = [
        {"type": "world_state_extension", "payload": {}},
        {"type": "event_msg", "payload": {"type": "unknown_item_completed"}},
    ]
    parsed = parse(parser, snapshot(META, *context, *mirrors, *unknowns))
    assert (parsed.record_count, parsed.noop_count, parsed.unsupported_count) == (
        7,
        4,
        2,
    )
    assert [row["gaps"] for row in parsed.observations] == [
        [],
        ["unsupported_content"],
        ["unsupported_content"],
    ]
    assert b"canary" not in canonical(parsed.observations)
