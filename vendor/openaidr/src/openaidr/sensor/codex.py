"""Bounded Codex branch extracted from OpenAIDR's transcript parser.

Tidewall extraction of src/openaidr/sensor/collectors.py at OpenAIDR
7ec2891b0904dad621bb13f24312121d05d4ca03 (Apache-2.0; see the vendor LICENSE).
Original SHA256 d3b44aef9dac7862a527ba2f2d5c327fb1d2d2b49cc406ba543729d86238414e.
Ancestry: Parser.codex, its content_text injection filter and its evidence
record-ID selection. This extraction yields record metadata before projection.
"""

from dataclasses import dataclass

from .collectors import native_id, native_record_id

# Preserved from the upstream Codex content_text(..., injected=True) filter.
INJECTED = (
    "<environment_context>",
    "<permissions instructions>",
    "<turn_aborted>",
    "<user_instructions>",
    "<collaboration_mode>",
    "# AGENTS.md instructions",
    "<app-context>",
    "<skills_instructions>",
)
_EVENT_MIRRORS = frozenset(
    {
        "user_message",
        "agent_message",
        "agent_message_delta",
        "agent_reasoning",
        "agent_reasoning_delta",
        "agent_reasoning_raw_content",
        "agent_reasoning_raw_content_delta",
        "task_started",
        "task_complete",
        "turn_started",
        "turn_complete",
        "turn_aborted",
        "token_count",
        "item_completed",
        "thread_settings_applied",
        "exec_command_begin",
        "exec_command_output_delta",
        "exec_command_end",
        "patch_apply_begin",
        "patch_apply_end",
        "mcp_tool_call_begin",
        "mcp_tool_call_end",
    }
)


class InvalidRecord(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class CodexRecord:
    kind: str
    record_id: str | None = None
    call_id: str | None = None
    tool_name: str | None = None
    gaps: tuple[str, ...] = ()


def _label(value: object) -> str:
    # The frame bounds discriminator size. Unknown labels never enter a record.
    if isinstance(value, str) and value:
        return value
    raise InvalidRecord()


def _content_presence(value: object) -> tuple[bool, bool]:
    """Adapt upstream content_text to check presence without collecting text."""
    if isinstance(value, str):
        value = [{"text": value}]
    elif not isinstance(value, list):
        raise InvalidRecord()

    present = unsupported = False
    for part in value:
        if not isinstance(part, dict) or not isinstance(part.get("text"), str):
            unsupported = True
        elif (text := part["text"].strip()) and not text.startswith(INJECTED):
            present = True
    return present, unsupported


class CodexParser:
    """Selected snapshot context. Only the claimed session ID is kept between records."""

    def __init__(self, version: str):
        self.version = version
        self.session_id: str | None = None

    def codex(self, r: dict) -> CodexRecord | None:
        # Branch order and recognized response-item types follow Parser.codex.
        p = r.get("payload")
        if not isinstance(p, dict):
            raise InvalidRecord()
        typ = _label(r.get("type"))
        if typ == "session_meta":
            session_id = native_id(p.get("id"))
            if session_id is None or p.get("cli_version") != self.version:
                raise InvalidRecord()
            if self.session_id is None:
                self.session_id = session_id
                return CodexRecord("session.start")
            if session_id != self.session_id:
                raise InvalidRecord()
            return None
        if typ in ("turn_context", "token_usage_record", "world_state"):
            return None
        if typ == "event_msg":
            if _label(p.get("type")) in _EVENT_MIRRORS:
                # task_complete is a turn marker. Mirrors have no separate row.
                return None
            return CodexRecord("sensor", gaps=("unsupported_content",))
        if typ != "response_item":
            return CodexRecord("sensor", gaps=("unsupported_content",))

        typ = _label(p.get("type"))
        if typ == "reasoning":
            return None
        record_id = native_record_id(
            {"uuid": r.get("uuid"), "id": p.get("id", r.get("id"))}
        )
        if typ == "message":
            role = _label(p.get("role"))
            if role in ("assistant", "developer", "system"):
                return None
            if role == "user":
                present, unsupported = _content_presence(p.get("content"))
                if present or unsupported:
                    gaps = ("unsupported_content",) if unsupported else ()
                    return CodexRecord("prompt", record_id, gaps=gaps)
                return None
        elif typ in ("function_call", "custom_tool_call"):
            # An upstream mapped action list can fan one call out. Keep one
            # invocation and defer linkage to the complete selected snapshot.
            name = p.get("name")
            if not isinstance(name, str):
                raise InvalidRecord()
            return CodexRecord(
                "tool.call",
                record_id,
                call_id=native_id(p.get("call_id")),
                tool_name=name,
            )
        elif typ in ("function_call_output", "custom_tool_call_output"):
            return CodexRecord(
                "tool.result", record_id, call_id=native_id(p.get("call_id"))
            )
        return CodexRecord("sensor", gaps=("unsupported_content",))
