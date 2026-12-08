"""Completed rollout selection, refusal, and disk-backed import recovery."""

import json
import os
from dataclasses import replace
from uuid import UUID

import pytest

from test_codex_transcript import META, PROMPT, frame, snapshot
from test_queue_ownership import A, B, obs, STREAM
from tidewall_collector import admission, state
from tidewall_collector.state import QueueError, QueueState

ROLLOUT = snapshot(
    META,
    {"type": "turn_context", "payload": {}},
    PROMPT,
    {"type": "future-kind", "payload": {"text": "private-payload-canary"}},
)


def select(queue, path, **options):
    from tidewall_collector.selected_source import import_selected_fd

    with path.open("rb") as f:
        return import_selected_fd(queue, A, f.fileno(), **options)


def test_replay_copy_changed_source_and_enrollment_isolation(tmp_path):
    original = tmp_path / "source-path-canary"
    copy = tmp_path / "copy"
    copy.write_bytes(ROLLOUT)
    original.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:
        first = select(q, original)
        assert isinstance(first.source_id, UUID) and first.source_id.version == 4
        assert (first.observations, first.noops, first.gaps, first.replayed) == (
            3,
            1,
            1,
            False,
        )
        token = q.next_batch(A).rows[0].data
        assert replace(first, replayed=True) == select(q, original, independent=True)
        with pytest.raises(QueueError, match="source_changed"):
            select(q, copy)
        second = select(q, copy, independent=True)
        assert second.source_id != first.source_id
        assert q.heartbeat(A)["pending"] == 6
    with QueueState.open(tmp_path / "q", A) as q:
        assert replace(first, replayed=True) == select(q, original)
        assert replace(second, replayed=True) == select(q, copy)
        stamp = original.stat()
        original.write_bytes(ROLLOUT.replace(b"future-kind", b"future-test"))
        os.utime(original, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        for independent in (False, True):
            with pytest.raises(QueueError, match="source_changed"):
                select(q, original, independent=independent)
        assert q.heartbeat(A)["pending"] == 6
        for path in q.path.iterdir():
            assert b"canary" not in path.read_bytes()
            assert path.stat().st_mode & 0o777 == 0o600
    from tidewall_collector.selected_source import import_selected_fd

    with QueueState.create(tmp_path / "other", B) as q, copy.open("rb") as f:
        b = import_selected_fd(q, B, f.fileno())
        assert b.source_id not in (first.source_id, second.source_id)
        assert (
            json.loads(q.next_batch(B).rows[0].data)["native_session_token"]
            != json.loads(token)["native_session_token"]
        )


@pytest.mark.parametrize(
    "kind,code",
    [
        ("partial", "incomplete_tail"),
        ("malformed", "invalid_json"),
        ("oversized", "oversized_input"),
        ("hardlink", "invalid_source"),
        ("write_only", "invalid_source"),
        ("closed", "invalid_source"),
        ("pipe", "invalid_source"),
        ("directory", "invalid_source"),
        ("uid", "invalid_source"),
        ("mutated", "source_changed"),
        ("wrong_queue_owner", "owner_mismatch"),
    ],
)
def test_refusal_never_claims_a_source_and_repair_is_first_import(
    tmp_path, monkeypatch, kind, code
):
    from tidewall_collector.selected_source import import_selected_fd

    p = tmp_path / "source"
    p.write_bytes(
        {"partial": ROLLOUT[:-1], "malformed": ROLLOUT + b"{\n"}.get(kind, ROLLOUT)
    )
    if kind == "oversized":
        with p.open("ab") as f:
            f.truncate((4 << 20) + 1)
    if kind == "hardlink":
        os.link(p, tmp_path / "link")
    with QueueState.create(tmp_path / "q", A) as q:
        q.admit_record(A, STREAM, 0, 1, [obs()])
        fd = os.open(
            tmp_path if kind == "directory" else p,
            os.O_WRONLY if kind == "write_only" else os.O_RDONLY,
        )
        if kind == "closed":
            os.close(fd)
            fd = -1
        if kind == "pipe":
            os.close(fd)
            fd, writer = os.pipe()
            os.close(writer)
        with monkeypatch.context() as patch:
            real_stat, read = os.fstat, os.pread
            if kind == "uid":

                class OtherOwner:
                    st_uid = os.getuid() + 1

                    def __getattr__(self, k):
                        return getattr(real_stat(fd), k)

                patch.setattr(
                    os, "fstat", lambda n: OtherOwner() if n == fd else real_stat(n)
                )
            if kind == "mutated":

                def mutate(n, length, offset):
                    data = read(n, length, offset)
                    with p.open("ab") as f:
                        f.write(b" ")
                    return data

                patch.setattr(os, "pread", mutate)
            if kind in (
                "wrong_queue_owner",
                "oversized",
                "hardlink",
                "uid",
                "pipe",
                "directory",
            ):
                patch.setattr(
                    os, "pread", lambda *args: pytest.fail("unexpected source read")
                )
            try:
                with pytest.raises(QueueError, match=f"^{code}$"):
                    import_selected_fd(q, B if kind == "wrong_queue_owner" else A, fd)
            finally:
                if fd >= 0:
                    os.close(fd)
        assert (
            q._load()["intent"] is None and q._load()["contract"] == admission.CONTRACT
        )
        assert q.heartbeat(A)["pending"] == 1
        if kind == "hardlink":
            (tmp_path / "link").unlink()
        p.write_bytes(ROLLOUT)
        assert not select(q, p).replayed


def test_short_reads_do_not_change_inherited_offset(tmp_path, monkeypatch):
    from tidewall_collector.selected_source import import_selected_fd

    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    read = os.pread
    monkeypatch.setattr(os, "pread", lambda fd, n, offset: read(fd, min(n, 13), offset))
    with QueueState.create(tmp_path / "q", A) as q, p.open("rb") as f:
        f.seek(7)
        assert import_selected_fd(q, A, f.fileno()).observations == 3
        assert f.tell() == 7


@pytest.mark.parametrize(
    "cut", ["after_intent", "after_first_row", "before_checkpoint"]
)
def test_only_complete_import_visible_after_crash_without_source(tmp_path, cut):
    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:

        def interrupt(name):
            if name == cut:
                raise OSError()

        q._boundary = interrupt
        with pytest.raises(QueueError, match="blocked_storage"):
            select(q, p)
        intent = q._load()["intent"]
        source_id = UUID(intent["stream"])
        assert q.heartbeat(A)["pending"] == q.checkpoint(A, source_id) == 0
        assert b"canary" not in b"".join(x.read_bytes() for x in q.path.iterdir())
        p.rename(tmp_path / "moved")
    with QueueState.open(tmp_path / "q", A) as q:
        assert q.heartbeat(A)["pending"] == 3
        assert [r.ordinal for r in q.next_batch(A).rows] == [1, 2, 3]
        assert q.checkpoint(A, source_id) == 1
        replay = select(q, tmp_path / "moved")
        assert replay.replayed and replay.source_id == source_id


def test_capacity_refuses_whole_source_without_retiring_ordinals(tmp_path, monkeypatch):
    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:
        with monkeypatch.context() as m:
            m.setattr(state, "DATA_LIMIT", 2200)
            with pytest.raises(QueueError, match="capacity_rejected"):
                select(q, p)
        assert q.next_batch(A) is None and q._load()["contract"] == admission.CONTRACT
        assert not select(q, p).replayed
        assert [r.ordinal for r in q.next_batch(A).rows] == [1, 2, 3]


def test_large_projected_import_fits_original_journal_budget(tmp_path):
    p = tmp_path / "source"
    p.write_bytes(frame(META) + frame(PROMPT) * 315)
    with QueueState.create(tmp_path / "q", A) as q:
        assert select(q, p).observations == 316
        rows = list(q._rows(q._load()))
        assert 224 << 10 < sum(len(row.data) for row in rows) <= 256 << 10
        assert sum(path.stat().st_size for path in q.path.glob("state.db*")) <= 1 << 20


def test_packed_metadata_capacity_refusal_leaves_legacy_flight_intact(
    tmp_path, monkeypatch
):
    p = tmp_path / "source"
    p.write_bytes(frame(META) + frame(PROMPT) * 200)
    with QueueState.create(tmp_path / "q", A) as q:
        q.admit_record(A, STREAM, 0, 1, [obs()])
        before = q.next_batch(A)
        with monkeypatch.context() as m:
            m.setattr(state, "PAYLOAD_LIMIT", 12 << 10)
            with pytest.raises(QueueError, match="capacity_rejected"):
                select(q, p)
        j = q._load()
        assert j["intent"] is None and j["contract"] == admission.CONTRACT
        assert j["next_ordinal"] == 2 and "selected_sources" not in j
        assert q.invalid_rows(A, before) == ()
        assert not select(q, p).replayed


@pytest.mark.parametrize("damage", ["schema", "expansion", "bounds", "contract"])
def test_damaged_selected_intent_cannot_publish_any_rows(tmp_path, damage):
    import base64
    import zlib

    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:

        def interrupt(name):
            if name == "after_intent":
                raise OSError()

        q._boundary = interrupt
        with pytest.raises(QueueError, match="blocked_storage"):
            select(q, p)
        j = q._load()
        intent = j["intent"]
        if damage == "schema":
            rows = json.loads(zlib.decompress(base64.b64decode(intent["packed"])))
            rows[1]["source_profile"] = "future-profile"
            intent["packed"] = base64.b64encode(
                zlib.compress(admission.canonical(rows))
            ).decode()
        if damage == "expansion":
            intent["packed"] = base64.b64encode(
                zlib.compress(b" " * (2 << 20))
            ).decode()
        if damage == "bounds":
            intent["rows"][-1][1] += 10
        if damage == "contract":
            intent["selected"][1]["contract"] = "other"
        q._save(j)
        with pytest.raises(
            QueueError,
            match="contract_mismatch" if damage == "contract" else "quarantined",
        ):
            q.next_batch(A)
        assert not q._spool.segments()
        assert q._load()["pending"] == 0
