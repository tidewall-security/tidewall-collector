"""Installed CLI checks for explicit, enrollment-gated file selection."""

import json
import subprocess
from uuid import UUID

import test_foundation_roundtrip as foundation
from test_codex_transcript import META, PROMPT, snapshot
from test_foundation_roundtrip import env

fleet = foundation.fleet
installed = foundation.installed

PROFILE = "codex-cli.transcript.1"


def import_session(f, path=None, *, state="A", profile=PROFILE, independent=False):
    args = f.args("import-session", state) + ["--source-profile", profile]
    if independent:
        args.append("--independent-source")
    if path is None:
        return subprocess.run(
            [*args, "--transcript-fd", "-1"],
            cwd=f.root,
            env=env(f.root),
            capture_output=True,
            text=True,
            timeout=10,
        )
    with path.open("rb") as source:
        fd = source.fileno()
        source.seek(2)  # Offset is caller-owned. The snapshot still starts at byte 0.
        result = subprocess.run(
            [*args, "--transcript-fd", str(fd)],
            cwd=f.root,
            env=env(f.root),
            pass_fds=(fd,),
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert source.tell() == 2
        return result


def assert_refused(result, code, *, status=2):
    assert result.returncode == status
    assert result.stdout == ""
    assert result.stderr == code + "\n"


def import_counts(result, *, observations, noops, gaps, replayed=False):
    assert result.returncode == 0, result.stderr
    assert result.stderr == "" and "canary" not in result.stdout
    summary = json.loads(result.stdout)
    source_id = summary.pop("source_id")
    assert str(UUID(source_id)) == source_id
    assert UUID(source_id).version == 4
    assert summary == {
        "observations": observations,
        "noops": noops,
        "gaps": gaps,
        "replayed": replayed,
    }
    return source_id


def test_installed_cli_requires_explicit_supported_profile_and_descriptor(fleet):
    f = fleet
    f.enrol()
    arrivals = f.root / "arrivals.jsonl"
    before = arrivals.read_bytes()
    for options in ((), ("--source-profile", PROFILE), ("--transcript-fd", "-1")):
        assert_refused(
            f.call("import-session", "A", *options, success=False), "invalid_arguments"
        )
    assert_refused(import_session(f, profile="foreign-canary"), "invalid_arguments")
    assert arrivals.read_bytes() == before


def test_installed_cli_checks_approval_before_an_invalid_descriptor(fleet):
    f = fleet
    pending = f.enrol()
    assert_refused(import_session(f), "device_pending", status=3)
    f.approve(pending)
    assert_refused(import_session(f), "invalid_source")
    assert json.loads(f.call("status", "A").stdout)["status"] == "active"

    path = f.root / "selected-path-canary.jsonl"
    path.write_bytes(snapshot(META, PROMPT))
    before = (f.root / "arrivals.jsonl").read_bytes()
    import_counts(import_session(f, path), observations=2, noops=0, gaps=0)
    assert (f.root / "arrivals.jsonl").read_bytes() == before

    assert (
        f.request(
            "PATCH",
            f'/v1/devices/{pending["device_id"]}',
            f.admin,
            {"status": "revoked"},
        )[0]
        == 200
    )
    assert_refused(f.call("refresh", "A", success=False), "device_revoked")
    assert_refused(import_session(f), "device_revoked")


def test_installed_cli_checks_queue_owner_before_an_invalid_descriptor(fleet):
    f = fleet
    f.enrol()
    f.call(
        "enrol",
        "B",
        "--origin",
        f.origin,
        secrets=[("--registration-fd", f.register())],
    )
    (f.root / "B/queue").rename(f.root / "B/own-queue")
    (f.root / "A/queue").rename(f.root / "B/queue")
    before = (f.root / "arrivals.jsonl").read_bytes()
    assert_refused(import_session(f, state="B"), "quarantined")
    assert (f.root / "arrivals.jsonl").read_bytes() == before


def test_installed_cli_refuses_bad_sources_without_claiming_or_emitting_them(fleet):
    f = fleet
    f.approve(f.enrol())
    f.call("refresh", "A")
    before = (f.root / "arrivals.jsonl").read_bytes()
    path = f.root / "selected-path-canary.jsonl"
    for source, diagnostic in [
        (snapshot(META, PROMPT)[:-1], "incomplete_tail"),
        (snapshot(META) + b'{"bad source canary"\n', "invalid_json"),
        (snapshot(PROMPT), "invalid_shape"),
        (
            snapshot(
                META, META | {"payload": META["payload"] | {"id": "different-canary"}}
            ),
            "invalid_shape",
        ),
        (
            snapshot(
                META | {"payload": META["payload"] | {"cli_version": "wrong-canary"}}
            ),
            "invalid_shape",
        ),
    ]:
        path.write_bytes(source)
        assert_refused(import_session(f, path), diagnostic)
        assert json.loads(f.call("status", "A").stdout)["heartbeat"]["pending"] == 0
        assert f.sql("select count(*) from agent_observations") == [(0,)]
    path.write_bytes(snapshot(META, PROMPT))
    import_counts(import_session(f, path), observations=2, noops=0, gaps=0)
    assert (f.root / "arrivals.jsonl").read_bytes() == before


def test_installed_cli_keeps_selected_parser_out_of_the_native_import_path(
    installed, tmp_path
):
    script = """
import sys
from tidewall_collector import cli, native_hook
assert not set(sys.modules).intersection({
    "tidewall_collector.selected_source",
    "tidewall_collector.codex_transcript",
    "tidewall_collector.transcript_contract",
})
"""
    result = subprocess.run(
        [installed.with_name("python"), "-I", "-c", script],
        cwd=tmp_path,
        env=env(tmp_path),
        capture_output=True,
        text=True,
        timeout=8,
    )
    assert result.returncode == 0, result.stderr


def test_valid_descriptor_stays_unread_until_queue_owner_and_approval_verified(
    tmp_path, monkeypatch
):
    import os

    import pytest

    from test_backend import ORIGIN, REG, Receiver
    from tidewall_collector.state import QueueState
    from tidewall_collector.tidewall_backend import BackendError, TidewallBackend

    path = tmp_path / "selected"
    path.write_bytes(snapshot(META, PROMPT))
    root = tmp_path / "state"
    backend = TidewallBackend(root)
    receiver = Receiver()
    receiver.refresh_failure = (
        202,
        b'{"status":"device_pending","reason":"device_pending","result":null}',
    )
    monkeypatch.setattr(backend, "_post", receiver)
    owner = backend.enrol(ORIGIN, REG, root)
    with path.open("rb") as source:
        reads = []
        pread = os.pread

        def spy(fd, count, offset):
            if fd == source.fileno():
                reads.append(offset)
            return pread(fd, count, offset)

        monkeypatch.setattr(os, "pread", spy)
        with QueueState.create(tmp_path / "other-queue", owner) as foreign:
            with pytest.raises(BackendError, match="owner_mismatch"):
                backend.import_session(owner, foreign, PROFILE, source.fileno())
        with QueueState.open(root / "queue", owner) as queue:
            with pytest.raises(BackendError, match="device_pending"):
                backend.import_session(owner, queue, PROFILE, source.fileno())
            assert not reads
            receiver.refresh_failure = None
            backend.import_session(owner, queue, PROFILE, source.fileno())
            assert reads[0] == 0
