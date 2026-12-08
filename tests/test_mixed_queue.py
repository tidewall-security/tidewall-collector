"""One FIFO preserves the enrollment's ordinals and each row's wire contract."""

import json
from dataclasses import replace

import pytest

from test_queue_ownership import A, STREAM, obs, receipt
from test_selected_source import ROLLOUT, select
from tidewall_collector import admission, state, transcript_contract
from tidewall_collector.state import InvalidHead, QueueError, QueueState


def reply(batch, version, count=None):
    return admission.canonical(receipt(batch, count) | {"version": version})


def test_v1_flight_survives_upgrade_and_mixed_prefixes_bind_versions(tmp_path):
    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:
        q.admit_record(A, STREAM, 0, 1, [obs()])
        old = q.next_batch(A)
        body = old.body
        assert q._load()["contract"] == admission.CONTRACT
    with QueueState.open(tmp_path / "q", A) as q:
        select(q, p)
        assert old.version == 1 and old.body == body
        q.admit_record(A, STREAM, 1, 2, [obs(2)])
        with pytest.raises(QueueError):
            q.apply_receipt(A, old, reply(old, 2))
        assert q.apply_receipt(A, old, reply(old, 1)) == 1
        lost = q.next_batch(A)
        assert [r.ordinal for r in lost.rows] == [2, 3, 4] and lost.version == 2
        assert json.loads(lost.body)["version"] == 2
    with QueueState.open(tmp_path / "q", A) as q:
        retry = q.next_batch(A)
        assert retry.rows == lost.rows and retry.batch_id != lost.batch_id
        for flight, ver in ((lost, 2), (retry, 1), (replace(retry, version=1), 1)):
            with pytest.raises(QueueError):
                q.apply_receipt(A, flight, reply(flight, ver))
        ack = reply(retry, 2, 2)
        assert q.apply_receipt(A, retry, ack) == 2
        assert q.apply_receipt(A, retry, ack) == 0
        tail = q.next_batch(A)
        assert tail.version == 2 and [r.ordinal for r in tail.rows] == [4]
        q.apply_receipt(A, tail, reply(tail, 2))
        last = q.next_batch(A)
        assert last.version == 1 and [r.ordinal for r in last.rows] == [5]
        q.apply_receipt(A, last, reply(last, 1))
        assert q.next_batch(A) is None


def test_selected_invalid_head_uses_pinned_validator_and_preserves_suffix(
    tmp_path, monkeypatch
):
    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:
        select(q, p)
        pending = q.next_batch(A)
        validate = transcript_contract.validate_observation

        def narrow(o):
            if o["kind"] == "session.start":
                raise admission.Invalid()
            validate(o)

        monkeypatch.setattr(transcript_contract, "validate_observation", narrow)
        assert q.invalid_rows(A, pending) == ((1, pending.rows[0].digest),)
        with pytest.raises(InvalidHead) as head:
            q.next_batch(A)
        q.finalize_invalid_head(A, head.value.ordinal, head.value.admission_digest)
        assert [r.ordinal for r in q.next_batch(A).rows] == [2, 3]
        assert q.heartbeat(A)["totals"]["row_schema_invalid"] == 1


def test_unknown_combined_contract_preserves_prepared_rows(tmp_path, monkeypatch):
    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:

        def cut(name):
            if name == "after_first_row":
                raise OSError()

        q._boundary = cut
        with pytest.raises(QueueError, match="blocked_storage"):
            select(q, p)
        before = q._spool.segments()[0].read_bytes()
    with monkeypatch.context() as m:
        m.setattr(admission, "COMBINED_CONTRACT", "future-contract")
        with QueueState.open(tmp_path / "q", A) as q:
            assert q.heartbeat(A)["state"] == "contract_mismatch"
            with pytest.raises(QueueError, match="contract_mismatch"):
                q.next_batch(A)
            assert q._spool.segments()[0].read_bytes() == before
            assert q._load()["intent"] and not q._load()["pending"]
    with QueueState.open(tmp_path / "q", A) as q:
        assert q.heartbeat(A)["pending"] == 3


def test_combined_expiry_and_corruption_keep_original_dispositions(
    tmp_path, monkeypatch
):
    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:
        now = 1_000_000
        monkeypatch.setattr(state.time, "time", lambda: now)
        q.admit_record(A, STREAM, 0, 1, [obs()])
        select(q, p)
        now += state.TTL
        assert q.next_batch(A) is None
        assert q.heartbeat(A)["totals"]["expired"] == 4
        copy = tmp_path / "copy"
        copy.write_bytes(ROLLOUT)
        select(q, copy, independent=True)
        path = q._spool.segments()[0]
        path.write_bytes(
            path.read_bytes().replace(b"session.start", b"session.forge", 1)
        )
        with pytest.raises(QueueError, match="quarantined"):
            q.next_batch(A)
        assert path.exists()


def test_mixed_contract_keeps_v1_admission_closed(tmp_path):
    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:
        select(q, p)
        assert (
            q._load()["contract"]
            == admission.CONTRACT + "+" + transcript_contract.CONTRACT + "/semantics-2"
        )
        v2 = json.loads(q.next_batch(A).rows[0].data)
        disposition = q.admit_record(A, STREAM, 0, 1, [v2, obs()])
        assert disposition.enqueued == 1 and disposition.losses == (
            ("invalid_shape", 1),
        )
        assert q.heartbeat(A)["pending"] == 4


def test_legacy_record_cannot_advance_selected_source_checkpoint(tmp_path):
    p = tmp_path / "source"
    p.write_bytes(ROLLOUT)
    with QueueState.create(tmp_path / "q", A) as q:
        selected = select(q, p)
        with pytest.raises(QueueError, match="invalid_position"):
            q.admit_record(A, selected.source_id, 1, 2, [obs()])
        assert q.checkpoint(A, selected.source_id) == 1
        assert q.heartbeat(A)["pending"] == 3
