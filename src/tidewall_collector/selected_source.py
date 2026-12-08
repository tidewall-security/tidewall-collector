"""Import a completed, explicitly selected file descriptor into its owning queue."""

import fcntl
import hmac
import os
import stat
from dataclasses import dataclass
from uuid import UUID, uuid4

from . import __version__, admission, codex_transcript, transcript_contract
from .state import Owner, QueueError, QueueState


@dataclass(frozen=True, slots=True)
class ImportResult:
    source_id: UUID
    observations: int
    noops: int
    gaps: int
    replayed: bool


def _identity(info: os.stat_result) -> tuple[int, int, int]:
    return info.st_dev, info.st_ino, getattr(info, "st_birthtime_ns", 0)


def _stamp(info: os.stat_result) -> tuple:
    return (
        _identity(info),
        info.st_mode,
        info.st_uid,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _snapshot(fd: int) -> tuple[os.stat_result, bytes]:
    if type(fd) is not int or fd < 0:
        raise QueueError("invalid_source")
    try:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.getuid()
            or before.st_nlink != 1
            or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY
        ):
            raise QueueError("invalid_source")
        if before.st_size > codex_transcript.MAX_INPUT_BYTES:
            raise QueueError("oversized_input")
        data = bytearray()
        while len(data) < before.st_size:
            chunk = os.pread(fd, min(65536, before.st_size - len(data)), len(data))
            if not chunk:
                raise QueueError("source_changed")
            data.extend(chunk)
        if _stamp(before) != _stamp(os.fstat(fd)):
            raise QueueError("source_changed")
        return before, bytes(data)
    except (OSError, OverflowError):
        raise QueueError("invalid_source") from None


def import_selected_fd(
    queue: QueueState, owner: Owner, fd: int, *, independent: bool = False
) -> ImportResult:
    with queue._operation(owner) as j:
        if not admission.known_contract(j["contract"]):
            raise QueueError("contract_mismatch")
        if type(independent) is not bool:
            raise QueueError("invalid_source")
        info, data = _snapshot(fd)
        physical = queue._mac(b"selected-file", admission.canonical(_identity(info)))
        # Key the content witness in the enrollment and physical-file domain. Neither
        # source bytes nor an unkeyed digest of them enter the journal.
        witness = hmac.new(queue._key, b"selected-snapshot\0", "sha256")
        witness.update(admission.canonical([physical, info.st_size, info.st_mtime_ns]))
        witness.update(data)
        stamp = witness.hexdigest()
        sources = j.get("selected_sources", {})
        prior = sources.get(physical)
        if prior is not None:
            if (
                prior["profile"] != transcript_contract.PROFILE
                or prior["contract"] != transcript_contract.CONTRACT
            ):
                raise QueueError("contract_mismatch")
            if prior["stamp"] != stamp:
                raise QueueError("source_changed")
            return ImportResult(UUID(prior["stream"]), *prior["counts"], replayed=True)
        if sources and not independent:
            raise QueueError("source_changed")
        stream = uuid4()
        try:
            parsed = codex_transcript.parse_snapshot(
                data, key=queue._key, source_id=stream, adapter_version=__version__
            )
        except codex_transcript.TranscriptError as exc:
            raise QueueError(exc.code) from None
        counts = [
            len(parsed.observations),
            parsed.noop_count,
            sum(bool(o["gaps"]) for o in parsed.observations),
        ]
        slot = {
            "profile": transcript_contract.PROFILE,
            "contract": transcript_contract.CONTRACT,
            "stamp": stamp,
            "stream": str(stream),
            "counts": counts,
        }
        queue._admit_selected(j, physical, slot, parsed.observations)
        return ImportResult(stream, *counts, replayed=False)
