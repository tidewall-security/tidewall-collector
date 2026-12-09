"""Qualify one completed native Codex rollout against the installed Collector and Server."""

import argparse
from contextlib import ExitStack, closing, contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import tempfile
from threading import Thread
import time
from uuid import UUID, uuid4

from codex_prompt_demo import (
    BINARY,
    BINARY_SHA,
    NativeClient,
    PATH,
    SERVER_SOURCE,
    VERSION,
    isolated_env,
    loopback_observer,
    sha,
    verify_collector,
    verify_source,
)
from native_prompt_demo import QualificationError, command, compact, get, owned, require
from native_prompt_receiver import receiver

WHEEL_SHA = "57a49fb264956875217a52188b8cb480ed3438d477533483d186ce4beee7004e"
PROFILE = "codex-cli.transcript.1"
TOOL = "tidewall_read_fixture"
CALL = "call_tidewall_qualification_fixture"
PROMPT = "Read the generated qualification fixture using one tool."
FINAL = "Qualification fixture read complete."
FILE = "tidewall-fixture.txt"
MODEL = "gpt-5.5"
PROVIDER = "tidewall-fixture"
SANDBOX = "/usr/bin/sandbox-exec"


def frames(number, item):
    response = {"id": f"resp_fixture_{number}"}
    events = [
        {"type": "response.created", "response": response},
        {"type": "response.output_item.done", "item": item},
        {
            "type": "response.completed",
            "response": {
                **response,
                "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
            },
        },
    ]
    return b"".join(
        b"event: " + event["type"].encode() + b"\ndata: " + compact(event) + b"\n\n"
        for event in events
    )


def scripted_item(number, request, canary):
    require(
        request.get("stream") is True and request.get("model") == MODEL,
        "unexpected_model_request",
    )
    if number == 1:
        advertised = [
            tool
            for tool in request["tools"]
            if tool.get("name") == TOOL and tool.get("type") == "function"
        ]
        require(
            len(advertised) == 1 and advertised[0]["parameters"]["properties"] == {},
            "missing_fixture_tool",
        )
        return {
            "type": "function_call",
            "call_id": CALL,
            "name": TOOL,
            "arguments": "{}",
        }
    require(number == 2, "response_budget_exhausted")
    outputs = [
        entry
        for entry in request["input"]
        if entry.get("type") == "function_call_output"
    ]
    require(
        len(outputs) == 1
        and outputs[0]["call_id"] == CALL
        and canary.encode() in compact(outputs[0]["output"]),
        "missing_linked_output",
    )
    return {
        "type": "message",
        "role": "assistant",
        "id": "msg_fixture_done",
        "content": [{"type": "output_text", "text": FINAL}],
    }


class ScriptedProvider(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def log_message(self, *_):
        pass

    def parse_request(self):
        valid = super().parse_request()
        if valid:
            self.server.requests += 1
        return valid

    def do_POST(self):
        try:
            require(
                self.path == "/v1/responses"
                and self.headers.get("Authorization") == "Bearer " + self.server.token,
                "unexpected_provider_request",
            )
            length = int(self.headers["Content-Length"])
            require(
                0 < length <= 1 << 20
                and self.headers.get("Transfer-Encoding") is None
                and self.headers.get("Content-Encoding") in (None, "identity"),
                "unexpected_request_body",
            )
            request = json.loads(self.rfile.read(length))
            self.server.responses += 1
            data = frames(
                self.server.responses,
                scripted_item(self.server.responses, request, self.server.canary),
            )
        except (QualificationError, ValueError, KeyError, TypeError, TimeoutError):
            self.send_error(422)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@contextmanager
def provider(canary):
    with HTTPServer(("127.0.0.1", 0), ScriptedProvider) as server:
        server.canary = canary
        server.token = secrets.token_hex(32)
        server.requests = server.responses = 0
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join()


def fixture_output(work, canary):
    fd = os.open(work / FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and info.st_nlink == 1,
            "invalid_fixture_file",
        )
        data = source.read(257)
    require(data == canary.encode(), "fixture_file_changed")
    return data.decode()


class FixtureClient(NativeClient):
    def __init__(self, argv, work, env, canary):
        self.work = work
        self.canary = canary
        self.thread = self.tool_turn = None
        super().__init__(argv, work, env, timeout=25)

    def send(self, value, deadline):
        if value.get("method") == "initialize":
            value["params"]["capabilities"] = {"experimentalApi": True}
        super().send(value, deadline)

    def notification(self, message):
        if message.get("method") != "item/tool/call" or "id" not in message:
            return super().notification(message)
        params = message["params"]
        require(
            self.thread
            and params["threadId"] == self.thread
            and params["tool"] == TOOL
            and params["callId"] == CALL
            and params["arguments"] == {}
            and self.tool_turn is None,
            "unexpected_dynamic_tool_request",
        )
        self.tool_turn = params["turnId"]
        self.send(
            {
                "id": message["id"],
                "result": {
                    "success": True,
                    "contentItems": [
                        {
                            "type": "inputText",
                            "text": fixture_output(self.work, self.canary),
                        }
                    ],
                },
            },
            time.monotonic() + self.timeout,
        )


def config(port):
    return f"""
model = "{MODEL}"
model_provider = "{PROVIDER}"
approval_policy = "never"
web_search = "disabled"
allow_login_shell = false
project_doc_max_bytes = 0
cli_auth_credentials_store = "file"
[analytics]
enabled = false
[feedback]
enabled = false
[otel]
exporter = "none"
metrics_exporter = "none"
[features]
plugins = false
apps = false
multi_agent = false
multi_agent_v2 = false
skip_host_skill_discovery = true
skill_mcp_dependency_install = false
shell_snapshot = false
shell_snapshot_v2 = false
shell_zsh_fork = false
statsig_gates = false
runtime_metrics = false
memories = false
code_mode = false
code_mode_only = false
[model_providers.{PROVIDER}]
name = "Tidewall scripted fixture"
base_url = "http://127.0.0.1:{port}/v1"
env_key = "TIDEWALL_FIXTURE_API_KEY"
requires_openai_auth = false
supports_websockets = false
wire_api = "responses"
request_max_retries = 0
stream_max_retries = 0
stream_idle_timeout_ms = 5000
"""


def network_policy(port, work, env):
    home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    require(not work.is_relative_to(home), "isolated_root_required")
    policy = (
        f'(version 1)(allow default)(deny network*)(allow network-outbound (remote ip "localhost:{port}"))'
        f"(deny file-read* (subpath {json.dumps(str(home))}))"
    )
    # Use a system interpreter outside the denied home to test the actual port filter.
    code = """import errno, socket, sys
with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=2): pass
try:
    socket.create_connection(("127.0.0.1", int(sys.argv[2])), timeout=2)
except OSError as error:
    assert error.errno in (errno.EACCES, errno.EPERM)
else:
    raise SystemExit(1)
"""
    with HTTPServer(("127.0.0.1", 0), ScriptedProvider) as blocked:
        result = subprocess.run(
            [
                SANDBOX,
                "-p",
                policy,
                "/usr/bin/python3",
                "-IB",
                "-c",
                code,
                str(port),
                str(blocked.server_port),
            ],
            env=env,
            cwd=work,
            timeout=10,
            capture_output=True,
        )
    require(result.returncode == 0, "network_policy_self_check_failed")
    return policy


@contextmanager
def selected_rollout(codex_home, supplied):
    # Validate only the RPC spelling before opening anything. Every component
    # below the fixture root is then accessed relative to an owned directory FD.
    prefix = str(codex_home) + "/"
    require(
        isinstance(supplied, str)
        and len(supplied) <= 1024
        and supplied.startswith(prefix),
        "isolated_rollout_mismatch",
    )
    relative = supplied[len(prefix) :]
    require(
        re.fullmatch(
            r"sessions/[0-9]{4}/[0-9]{2}/[0-9]{2}/rollout-[a-zA-Z0-9-]{1,128}\.jsonl",
            relative,
        ),
        "isolated_rollout_mismatch",
    )
    *dirs, filename = relative.split("/")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    with ExitStack() as stack:
        parent = os.open(codex_home.parent, flags)
        stack.callback(os.close, parent)
        require(os.fstat(parent).st_uid == os.getuid(), "invalid_rollout_directory")
        for name in (codex_home.name, *dirs):
            parent = os.open(name, flags, dir_fd=parent)
            stack.callback(os.close, parent)
            require(os.fstat(parent).st_uid == os.getuid(), "invalid_rollout_directory")
        fd = os.open(
            filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
        )
        file = stack.enter_context(os.fdopen(fd, "rb"))
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and info.st_nlink == 1,
            "invalid_rollout",
        )
        yield file


def guarded_binary(binary, policy, work, env):
    require(
        binary == binary.resolve()
        and stat.S_ISREG(binary.lstat().st_mode)
        and sha(binary) == BINARY_SHA,
        "codex_binary_digest_mismatch",
    )
    argv = [SANDBOX, "-p", policy, binary]
    version = subprocess.run(
        [*argv, "--version"], env=env, cwd=work, capture_output=True, timeout=10
    )
    require(
        version.returncode == 0
        and version.stdout.strip() == f"codex-cli {VERSION}".encode(),
        "codex_binary_version_mismatch",
    )
    return argv


def native_session(root, binary, canary):
    home, codex_home, work = [root / name for name in ("home", "codex", "work")]
    for directory in (home, codex_home, work):
        directory.mkdir(mode=0o700)
    (work / FILE).write_text(canary)
    with provider(canary) as service:
        port = service.server_port
        env = {
            **isolated_env(home, root),
            "CODEX_HOME": str(codex_home),
            "PATH": PATH,
            "NO_PROXY": "*",
            "SHELL": "/bin/sh",
            "OPENAI_BASE_URL": f"http://127.0.0.1:{port}/v1",
            "TIDEWALL_FIXTURE_API_KEY": service.token,
        }
        (codex_home / "config.toml").write_text(config(port))
        policy = network_policy(port, work, env)
        argv = guarded_binary(binary, policy, work, env)
        with FixtureClient([*argv, "app-server", "--stdio"], work, env, canary) as rpc:
            started = rpc.call(
                "thread/start",
                {
                    "cwd": str(work),
                    "ephemeral": False,
                    "approvalPolicy": "never",
                    "sandbox": "read-only",
                    "model": MODEL,
                    "modelProvider": PROVIDER,
                    "dynamicTools": [
                        {
                            "type": "function",
                            "name": TOOL,
                            "description": "Read the generated qualification fixture.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {},
                                "additionalProperties": False,
                            },
                            "deferLoading": False,
                        }
                    ],
                },
            )
            require(
                started["cwd"] == str(work)
                and started["modelProvider"] == PROVIDER
                and started["model"] == MODEL
                and started["approvalPolicy"] == "never"
                and started["sandbox"]["type"] == "readOnly"
                and not started["sandbox"].get("networkAccess")
                and started["instructionSources"] == [],
                "thread_settings_mismatch",
            )
            rpc.thread = str(UUID(started["thread"]["id"]))
            turn, events = rpc.turn(rpc.thread, PROMPT)
            completed = [
                e["params"]["turn"]["status"]
                for e in events
                if e["method"] == "turn/completed"
                and e["params"]["turn"]["id"] == turn
                and e["params"]["threadId"] == rpc.thread
            ]
            items = [
                e["params"]["item"] for e in events if e["method"] == "item/completed"
            ]
            tools = [item for item in items if item["type"] == "dynamicToolCall"]
            require(
                completed == ["completed"]
                and rpc.tool_turn == turn
                and len(tools) == 1
                and tools[0]["status"] == "completed"
                and tools[0]["success"] is True
                and canary.encode() in compact(tools[0])
                and [item["text"] for item in items if item["type"] == "agentMessage"]
                == [FINAL],
                "native_turn_incomplete",
            )
            supplied = started["thread"].get("path") or rpc.call(
                "thread/read", {"threadId": rpc.thread, "includeTurns": False}
            )["thread"].get("path")
            rpc.process.stdin.close()
            require(rpc.process.wait(timeout=8) == 0, "native_eof_failed")
        require(
            service.requests == service.responses == 2, "unexpected_provider_requests"
        )
    return supplied, rpc.thread


def inspect_rollout(source, thread, canary):
    data = source.read((4 << 20) + 1)
    require(0 < len(data) <= 4 << 20 and data.endswith(b"\n"), "native_rollout_framing")
    rows = [json.loads(line) for line in data.splitlines()]
    meta = rows[0]
    require(
        meta["type"] == "session_meta"
        and meta["payload"]["id"] == thread
        and meta["payload"]["cli_version"] == VERSION
        and PROMPT.encode() in data,
        "native_identity_mismatch",
    )
    items = [row["payload"] for row in rows if row["type"] == "response_item"]
    calls = [item for item in items if item.get("type") == "function_call"]
    outputs = [item for item in items if item.get("type") == "function_call_output"]
    require(
        len(calls) == len(outputs) == 1
        and calls[0]["name"] == TOOL
        and calls[0]["call_id"] == outputs[0]["call_id"] == CALL
        and canary.encode() in compact(outputs[0]["output"]),
        "native_rollout_pair_mismatch",
    )
    return len(rows), [
        i["id"] for i in items if isinstance(i.get("id"), str) and i["id"]
    ]


def protected(value, markers):
    require(
        all(marker.encode() not in value for marker in markers),
        "private_fixture_data_exposed",
    )


def verify_view(rows):
    by_kind = {row["kind"]: row for row in rows}
    require(
        len(rows) == 4
        and set(by_kind) == {"session.start", "prompt", "tool.call", "tool.result"},
        "session_view_kinds",
    )
    for row in rows:
        require(
            row["source_profile"] == PROFILE
            and row["agent_version"] == VERSION
            and row["channel"] == "transcript"
            and row["assessment_status"] == "not_assessed"
            and row["source_at"]
            and row["received_at"]
            and row["provenance"]["record_origin"] in ("native", "parser_generated")
            and row["provenance"]["byte_position"] > 0,
            "session_view_provenance",
        )
        if row["kind"].startswith("tool."):
            require(
                row["tool_name"] == "unknown"
                and row["gaps"] == ["unsupported_content"],
                "unknown_tool_gap_missing",
            )
        else:
            require(
                row["gaps"] == [] and row["tool_call_correlation"] is None,
                "unexpected_session_gap",
            )
    correlation = by_kind["tool.call"]["tool_call_correlation"]
    require(
        isinstance(correlation, str)
        and len(correlation) == 64
        and by_kind["tool.result"]["tool_call_correlation"] == correlation,
        "session_call_unlinked",
    )


def roundtrip(cli, server, root, supplied, source, thread, canary):
    state = root / "enrollment"
    work = root / "work"
    classifier_key = root / "classifier-fixture-key"
    classifier_key.write_text(secrets.token_hex(32))
    config = {"tenant_id": str(uuid4()), "api_key_file": str(classifier_key)}
    with (
        loopback_observer() as trap,
        receiver(server, root, "collection", config, trap.server_port) as (
            port,
            admin,
            _,
        ),
    ):

        def args(name, *extra):
            return [
                str(cli),
                name,
                "--state-root",
                str(state),
                "--fixture-loopback-http",
                *extra,
            ]

        token = get(
            port,
            admin,
            "POST",
            "/v1/registration-tokens",
            {
                "name": "scripted Codex collection fixture",
                "purpose": "collector_write",
                "policy_id": "fixture-policy",
                "expires_at": (datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
            },
        )["token"]
        device = json.loads(
            command(
                args("enrol", "--origin", f"http://127.0.0.1:{port}"),
                work,
                secrets=[("--registration-fd", token.encode())],
            ).stdout
        )
        get(
            port,
            admin,
            "POST",
            f"/v1/devices/{device['device_id']}/approve",
            {"confirmation_code": device["confirmation_code"]},
        )
        fd = source.fileno()
        records, ids = inspect_rollout(source, thread, canary)
        markers = [
            canary,
            PROMPT,
            FINAL,
            TOOL,
            CALL,
            thread,
            str(work),
            supplied,
            *ids,
        ]
        summary = None
        for replay in (False, True):
            result = subprocess.run(
                args(
                    "import-session",
                    "--source-profile",
                    PROFILE,
                    "--transcript-fd",
                    str(fd),
                ),
                pass_fds=(fd,),
                env=isolated_env(root, root),
                cwd=work,
                capture_output=True,
                timeout=12,
            )
            require(
                result.returncode == 0 and not result.stderr,
                "installed_import_failed",
            )
            protected(result.stdout, markers)
            response = json.loads(result.stdout)
            require(
                response["replayed"] is replay
                and response["observations"] == 4
                and response["gaps"] == 2
                and response["noops"] + 4 == records,
                "unexpected_import_counts",
            )
            if summary is None:
                summary = response
            else:
                require(
                    summary["source_id"] == response["source_id"],
                    "source_replay_mismatch",
                )
        for file in state.rglob("*"):
            if file.is_file():
                protected(file.read_bytes(), markers)
        acknowledged = json.loads(command(args("ship"), work).stdout)["acknowledged"]
        require(acknowledged == 4, "shipping_receipt_mismatch")
        sessions = get(port, admin, "GET", "/v1/agent-sessions")["items"]
        require(
            len(sessions) == 1 and sessions[0]["agent"] == "codex-cli",
            "unexpected_sessions",
        )
        page = get(
            port,
            admin,
            "GET",
            f"/v1/agent-sessions/{sessions[0]['session_id']}/observations",
        )
        protected(compact([sessions, page]), markers)
        require(page["next_cursor"] is None, "unexpected_observation_page")
        verify_view(page["items"])
        with closing(
            sqlite3.connect(f"file:{root}/fixture.db?mode=ro", uri=True)
        ) as db:
            for table in (
                "interactions",
                "interaction_contents",
                "native_prompt_observations",
                "native_prompt_decisions",
                "native_prompt_assessments",
                "native_prompt_deliveries",
            ):
                require(
                    db.execute(f"select count(*) from {table}").fetchone() == (0,),
                    "unexpected_assessment_state",
                )
        for file in root.glob("fixture.db*"):
            protected(file.read_bytes(), markers)
        require(trap.request_count == 0, "unexpected_classifier_request")
    return {
        "records": records,
        "noops": summary["noops"],
        "gaps": 2,
        "acknowledged": acknowledged,
        "replay_verified": True,
        "call_result_linked": True,
        "classifier_requests": 0,
        "observations": [
            {
                key: row[key]
                for key in (
                    "kind",
                    "gaps",
                    "source_profile",
                    "agent_version",
                    "tool_name",
                )
                if key in row
            }
            for row in page["items"]
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", type=Path, required=True)
    parser.add_argument("--collector-wheel", type=Path, required=True)
    parser.add_argument("--server-root", type=Path, required=True)
    parser.add_argument("--codex-binary", type=Path, default=BINARY)
    parser.add_argument("--receipt", type=Path, required=True)
    options = parser.parse_args()
    os.umask(0o077)
    require(not os.path.lexists(options.receipt), "receipt_already_exists")
    repo = Path(__file__).resolve().parents[1]
    helpers = [
        "scripts/" + name
        for name in (
            "codex_collection_demo.py",
            "codex_prompt_demo.py",
            "native_prompt_demo.py",
            "native_prompt_receiver.py",
        )
    ]
    harness_source = verify_source(repo, "HEAD", helpers)
    with tempfile.TemporaryDirectory(prefix="twcs-", dir="/private/tmp") as tmp:
        root = Path(tmp)
        owned(root)
        artifact = verify_collector(
            options.collector, options.collector_wheel, WHEEL_SHA, root
        )
        server = options.server_root.resolve()
        head = verify_source(
            server, SERVER_SOURCE, ["app", "contracts", "alembic", "alembic.ini"]
        )
        canary = "fixture-output-" + secrets.token_hex(20)
        supplied, thread = native_session(root, options.codex_binary, canary)
        with selected_rollout(root / "codex", supplied) as source:
            result = roundtrip(
                options.collector, server, root, supplied, source, thread, canary
            )
    require(
        verify_source(repo, harness_source, helpers) == harness_source,
        "harness_changed_during_run",
    )
    require(not root.exists(), "fixture_cleanup_failed")
    result.update(
        harness_source=harness_source,
        collector=artifact,
        server_source=head,
        server_runtime_source=SERVER_SOURCE,
        codex_sha256=BINARY_SHA,
        codex_version=VERSION,
        provider="scripted_loopback",
        provider_requests=2,
        catalog_requests=0,
        native_tool="fixture_dynamic",
        native_eof_exit_code=0,
        isolated_root_removed=True,
    )
    with options.receipt.open("x") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(
            str(exc) if type(exc) is QualificationError else type(exc).__name__,
            file=sys.stderr,
        )
        raise SystemExit(1)
