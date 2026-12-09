"""Dependency-free admission and receipt validation for Codex transcript v2."""

import re
from datetime import datetime

from . import UPSTREAM_SHA
from .admission import (
    GAPS as V1_GAPS,
)
from .admission import (
    HEX,
    MAX_BATCH,
    UUID4,
    Invalid,
    canonical,
    check_observation_size,
    integer,
    match,
    require,
    wire_json,
)

# SHA256 of contracts/codex_transcript_v2.json.
CONTRACT = "534f2a2d50168c954944f882f86d14cd906d28cc4f5ee63229103a6b4d481432"
VERSION = 2
PROFILE = "codex-cli.transcript.1"
AGENT = "codex-cli"
AGENT_VERSION = "0.174.0"

TOOL_NAMES = ("exec_command", "write_stdin", "unknown")
ADAPTER_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
_SOURCE_TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z"
)
_GAPS = V1_GAPS | {"duplicate_tool_call", "ambiguous_tool_result"}
_TOOL_GAPS = {
    "missing_native_tool_call_id",
    "missing_tool_call",
    "duplicate_tool_call",
    "ambiguous_tool_result",
}
_REQUIRED = {
    "source",
    "agent",
    "agent_version",
    "source_profile",
    "upstream_sha",
    "adapter_version",
    "kind",
    "availability",
    "gaps",
    "native_session_token",
}
_OPTIONAL = {"native_tool_call_token", "tool_name", "source_at"}
_SOURCE_TOKENS = {
    "parser_observation_token",
    "parser_logical_token",
    "stream_token",
    "record_token",
}
_SOURCE_FIELDS = _SOURCE_TOKENS | {
    "channel",
    "parser_evidence_version",
    "byte_position",
    "part",
    "record_origin",
}


def _validate_tool_linkage(observation: dict, gaps: set[str]) -> None:
    kind = observation["kind"]
    has_token = "native_tool_call_token" in observation
    has_name = "tool_name" in observation
    link_gaps = gaps & _TOOL_GAPS
    if kind not in ("tool.call", "tool.result"):
        require(not has_token and not has_name and not link_gaps)
        return

    if has_name:
        require(observation["tool_name"] in TOOL_NAMES)
        require(observation["tool_name"] != "unknown" or "unsupported_content" in gaps)
    if has_token:
        require(match(HEX, observation["native_tool_call_token"]) and not link_gaps)
    elif kind == "tool.call":
        require(link_gaps in ({"missing_native_tool_call_id"}, {"duplicate_tool_call"}))
    else:
        require(
            not has_name
            and link_gaps
            in (
                {"missing_tool_call"},
                {"missing_native_tool_call_id", "missing_tool_call"},
                {"ambiguous_tool_result"},
            )
        )


def _validate(observation: dict) -> None:
    require(
        type(observation) is dict
        and _REQUIRED <= observation.keys() <= _REQUIRED | _OPTIONAL
    )
    require(
        observation["source_profile"] == PROFILE
        and observation["agent"] == AGENT
        and observation["agent_version"] == AGENT_VERSION
        and observation["upstream_sha"] == UPSTREAM_SHA
    )
    adapter_version = observation["adapter_version"]
    require(match(ADAPTER_VERSION, adapter_version) and len(adapter_version) <= 24)
    require(match(HEX, observation["native_session_token"]))
    kind = observation["kind"]
    require(kind in ("session.start", "prompt", "tool.call", "tool.result", "sensor"))
    availability = observation["availability"]
    require(
        availability
        in (
            "metadata_only",
            "capture_disabled",
            "redacted",
            "truncated",
            "unsupported",
            "source_unavailable",
        )
    )

    gaps = observation["gaps"]
    require(
        type(gaps) is list
        and len(gaps) <= 8
        and all(isinstance(gap, str) and gap in _GAPS for gap in gaps)
        and gaps == sorted(set(gaps))
        and "missing_native_session_id" not in gaps
        and ("content_truncated" not in gaps or availability == "truncated")
        and (kind != "sensor" or gaps)
    )
    _validate_tool_linkage(observation, set(gaps))
    if "source_at" in observation:
        require(match(_SOURCE_TIME, observation["source_at"]))
        datetime.fromisoformat(observation["source_at"])

    source = observation["source"]
    require(type(source) is dict and source.keys() == _SOURCE_FIELDS)
    require(
        source["channel"] == "transcript"
        and all(match(HEX, source[field]) for field in _SOURCE_TOKENS)
        and integer(source["parser_evidence_version"], 1, 1)
        and integer(source["byte_position"], 1)
        and integer(source["part"], 0, 65535)
        and source["record_origin"] in ("native", "parser_generated")
        and (
            kind not in ("session.start", "sensor")
            or source["record_origin"] == "parser_generated"
        )
    )
    check_observation_size(canonical(observation))


def validate_observation(observation: dict) -> None:
    """Reject any shape outside the selected transcript profile."""
    try:
        _validate(observation)
    except (ValueError, TypeError, KeyError, OverflowError):
        pass
    else:
        return
    raise Invalid()


def receipt(
    data: bytes, enrollment: str, batch: str, expected: tuple[tuple[int, str], ...]
) -> list[str]:
    """Return outcomes for a nonempty prefix of the original v2 flight."""
    body = wire_json(data, MAX_BATCH)
    require(
        type(body) is dict
        and body.keys() == {"version", "enrollment_id", "batch_id", "results"}
        and integer(body["version"], VERSION, VERSION)
        and body["enrollment_id"] == enrollment
        and match(UUID4, body["enrollment_id"])
        and body["batch_id"] == batch
        and match(UUID4, body["batch_id"])
    )
    rows = body["results"]
    require(type(rows) is list and 1 <= len(rows) <= len(expected) <= 32)
    outcomes = []
    for row, (ordinal, digest) in zip(rows, expected):
        require(
            type(row) is dict
            and integer(row.get("ordinal"), 1)
            and row["ordinal"] == ordinal
            and match(HEX, row.get("digest"))
            and row["digest"] == digest
        )
        common = {"ordinal", "digest", "outcome"}
        if row.get("outcome") in ("accepted", "duplicate"):
            require(
                row.keys() == common | {"event_id"} and match(UUID4, row["event_id"])
            )
            outcomes.append(row["outcome"])
        else:
            require(
                row.keys() == common | {"reason"}
                and row["outcome"] == "rejected"
                and row["reason"] in ("identity_conflict", "retired_ordinal")
            )
            outcomes.append(
                "server_conflict"
                if row["reason"] == "identity_conflict"
                else "retired_ordinal"
            )
    return outcomes
