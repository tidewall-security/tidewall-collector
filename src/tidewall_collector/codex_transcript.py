"""Project a complete in-memory Codex rollout to bounded transcript metadata."""

import hmac
from collections import Counter
from dataclasses import dataclass
from typing import Literal, get_args
from uuid import UUID

from openaidr.sensor.codex import CodexParser, CodexRecord, InvalidRecord

from . import UPSTREAM_SHA, admission, transcript_contract
from .projection import _source_time

MAX_INPUT_BYTES = 4 << 20
MAX_FRAME_BYTES = 64 << 10
MAX_PROJECTED_BYTES = 256 << 10
MAX_OBSERVATIONS = 512

ErrorCode = Literal[
    "invalid_shape", "invalid_json", "incomplete_tail", "oversized_input"
]


class TranscriptError(ValueError):
    """A closed refusal safe to expose without the selected source."""

    def __init__(self, code: ErrorCode):
        if code not in get_args(ErrorCode):
            raise ValueError("unknown transcript refusal code")
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class ParsedTranscript:
    observations: tuple[dict, ...]
    record_count: int
    noop_count: int
    unsupported_count: int


def _token(key: bytes, source_id: UUID, domain: str, *parts: str) -> str:
    scope = "\0".join((transcript_contract.PROFILE, str(source_id), domain, *parts))
    return hmac.digest(key, scope.encode("utf-8"), "sha256").hex()


def _project(
    record: CodexRecord,
    raw: dict,
    position: int,
    session_token: str,
    stream_token: str,
    *,
    key: bytes,
    source_id: UUID,
    adapter_version: str,
) -> dict:
    part = 0 if record.kind in ("session.start", "sensor") else 1
    native = record.record_id is not None
    origin = "native" if native else "parser_generated"
    record_key = record.record_id or str(position)
    source = {
        "channel": "transcript",
        "parser_observation_token": _token(
            key, source_id, "observation", str(position), str(part)
        ),
        "parser_logical_token": _token(
            key, source_id, "logical", record.kind, origin, record_key
        ),
        "parser_evidence_version": 1,
        "stream_token": stream_token,
        "byte_position": position,
        "part": part,
        "record_token": _token(key, source_id, "record", origin, record_key),
        "record_origin": origin,
    }
    gaps = list(record.gaps)
    observation = {
        "source": source,
        "agent": transcript_contract.AGENT,
        "agent_version": transcript_contract.AGENT_VERSION,
        "source_profile": transcript_contract.PROFILE,
        "upstream_sha": UPSTREAM_SHA,
        "adapter_version": adapter_version,
        "kind": record.kind,
        "native_session_token": session_token,
        "gaps": gaps,
    }
    if "timestamp" in raw:
        source_at = _source_time(raw["timestamp"])
        if source_at is None:
            gaps.append("malformed_record")
        else:
            observation["source_at"] = source_at
    if record.call_id is not None:
        observation["native_tool_call_token"] = _token(
            key, source_id, "call", record.call_id
        )
    elif record.kind in ("tool.call", "tool.result"):
        gaps.append("missing_native_tool_call_id")
    if record.tool_name in transcript_contract.TOOL_NAMES:
        observation["tool_name"] = record.tool_name
    elif record.tool_name is not None:
        observation["tool_name"] = "unknown"
    if observation.get("tool_name") == "unknown":
        gaps.append("unsupported_content")
    return observation


def _resolve_tool_links(observations: list[dict]) -> None:
    # The list is capped before entering this pass. Count the whole snapshot
    # before assigning any result authority to a potentially repeated call ID.
    calls = Counter(
        row["native_tool_call_token"]
        for row in observations
        if row["kind"] == "tool.call" and "native_tool_call_token" in row
    )
    pending: dict[str, str] = {}
    matched: set[str] = set()
    for row in observations:
        token = row.get("native_tool_call_token")
        if row["kind"] == "tool.call" and token is not None:
            if calls[token] == 1:
                pending[token] = row["tool_name"]
            else:
                del row["native_tool_call_token"]
                row["gaps"].append("duplicate_tool_call")
        elif row["kind"] == "tool.result":
            if token in pending:
                name = pending.pop(token)
                matched.add(token)
                row["tool_name"] = name
                if name == "unknown":
                    row["gaps"].append("unsupported_content")
            else:
                row.pop("native_tool_call_token", None)
                gap = (
                    "ambiguous_tool_result"
                    if calls[token] > 1 or token in matched
                    else "missing_tool_call"
                )
                row["gaps"].append(gap)


def _decode(raw: bytes, parser: CodexParser) -> tuple[dict, CodexRecord | None]:
    try:
        value = admission.wire_json(raw, MAX_FRAME_BYTES, allow_float=True)
    except admission.Invalid:
        pass
    else:
        if isinstance(value, dict):
            try:
                return value, parser.codex(value)
            except InvalidRecord:
                pass
        raise TranscriptError("invalid_shape")
    raise TranscriptError("invalid_json")


def parse_snapshot(
    data: bytes, *, key: bytes, source_id: UUID, adapter_version: str
) -> ParsedTranscript:
    """Validate the whole snapshot. Source selection and admission belong to the caller."""
    if (
        type(data) is not bytes
        or not data
        or type(key) is not bytes
        or len(key) != 32
        or not isinstance(source_id, UUID)
        or not admission.match(transcript_contract.ADAPTER_VERSION, adapter_version)
        or len(adapter_version) > 24
    ):
        raise TranscriptError("invalid_shape")
    if len(data) > MAX_INPUT_BYTES:
        raise TranscriptError("oversized_input")
    if not data.endswith(b"\n"):
        raise TranscriptError("incomplete_tail")

    parser = CodexParser(transcript_contract.AGENT_VERSION)
    stream_token = _token(key, source_id, "stream")
    session_token = None
    observations = []
    record_count = noop_count = position = 0
    while position < len(data):
        end = data.index(b"\n", position) + 1
        if end - position > MAX_FRAME_BYTES:
            raise TranscriptError("oversized_input")
        raw, record = _decode(data[position:end], parser)
        record_count += 1
        if record is None:
            noop_count += 1
        else:
            if parser.session_id is None:
                raise TranscriptError("invalid_shape")
            if session_token is None:
                session_token = _token(key, source_id, "session", parser.session_id)
            if len(observations) == MAX_OBSERVATIONS:
                raise TranscriptError("oversized_input")
            observations.append(
                _project(
                    record,
                    raw,
                    position + 1,
                    session_token,
                    stream_token,
                    key=key,
                    source_id=source_id,
                    adapter_version=adapter_version,
                )
            )
        position = end
    if session_token is None:
        raise TranscriptError("invalid_shape")

    _resolve_tool_links(observations)
    unsupported_count = projected_bytes = 0
    for row in observations:
        gaps = row["gaps"] = sorted(set(row["gaps"]))
        unsupported = "unsupported_content" in gaps
        unsupported_count += unsupported
        if "malformed_record" in gaps:
            row["availability"] = "source_unavailable"
        else:
            row["availability"] = "unsupported" if unsupported else "metadata_only"
        projected_bytes += len(admission.canonical(row))
        if projected_bytes > MAX_PROJECTED_BYTES:
            raise TranscriptError("oversized_input")
    return ParsedTranscript(
        tuple(observations), record_count, noop_count, unsupported_count
    )
