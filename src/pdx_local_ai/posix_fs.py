"""POSIX file identity and containment for text intake.

Windows intake keeps its handle and final-path checks. This module is the
native counterpart: open without following symlinks, bind identity to the
opened descriptor, and reject any component that leaves the configured root.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from pathlib import Path

from .validation import ContractError

_STREAM_CHUNK = 64 * 1024


def root_authority(stored: str) -> tuple[str, int, str]:
    info = _lstat(stored)
    if stat.S_ISLNK(info.st_mode):
        raise ContractError("source root is a reparse point")
    if not stat.S_ISDIR(info.st_mode):
        raise ContractError("source root could not be opened")
    if os.path.realpath(stored) != stored:
        raise ContractError("source root canonical path does not match")
    return stored, int(info.st_dev), str(info.st_ino)


def expand(root: Path, components: list[str]) -> tuple[list[str] | None, str | None]:
    root_info = _lstat(root)
    current = Path(root)
    expanded: list[str] = []
    for index, part in enumerate(components):
        child = current / part
        try:
            info = os.lstat(child)
        except FileNotFoundError:
            raise ContractError("source path is missing") from None
        if stat.S_ISLNK(info.st_mode):
            return None, "reparse_point"
        if int(info.st_dev) != int(root_info.st_dev):
            return None, "path_escaped_root"
        if not _directly_under(current, child):
            return None, "path_escaped_root"
        last = index == len(components) - 1
        if not last and not stat.S_ISDIR(info.st_mode):
            return None, "path_normalization_failed"
        if last and not stat.S_ISREG(info.st_mode):
            return None, "path_normalization_failed"
        expanded.append(part)
        current = child
    return expanded, None


def spool_text(path: Path, relative_path: str, root: Path):
    from .text_intake_route import ControlledSnapshot

    root_info = _lstat(root)
    descriptor = _open_nofollow(path)
    spool_path: str | None = None
    spool_fd: int | None = None
    try:
        before = os.fstat(descriptor)
        _require_regular_match(path, before)
        if int(before.st_dev) != int(root_info.st_dev) or not _under(root, path):
            raise ContractError("opened handle escaped source root")
        spool_fd, spool_path = tempfile.mkstemp(prefix="pdx-text-snapshot-")
        digest = hashlib.sha256()
        size = 0
        while True:
            payload = os.read(descriptor, _STREAM_CHUNK)
            if not payload:
                break
            written = os.write(spool_fd, payload)
            if written != len(payload):
                raise ContractError("controlled snapshot spool could not be created")
            digest.update(payload)
            size += len(payload)
        after = os.fstat(descriptor)
        current = os.lstat(path)
        if (
            _identity(before) != _identity(after)
            or _identity(after) != _identity(current)
            or before.st_size != size
            or after.st_size != size
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise ContractError("source changed while creating controlled byte snapshot")
        os.fsync(spool_fd)
        os.lseek(spool_fd, 0, os.SEEK_SET)
        verified = _hash_fd(spool_fd)
        spool_info = os.fstat(spool_fd)
        if verified != (digest.hexdigest(), size) or spool_info.st_size != size:
            raise ContractError("controlled snapshot spool is not intact")
        os.fchmod(spool_fd, stat.S_IRUSR)
        sealed = os.fstat(spool_fd)
        if _identity(sealed) != _identity(spool_info) or sealed.st_size != size:
            raise ContractError("controlled snapshot spool is not intact")
        snapshot = ControlledSnapshot(
            relative_path=relative_path,
            final_path=str(path),
            spool_path=spool_path,
            size=size,
            mtime_ns=int(before.st_mtime_ns),
            volume_serial=str(before.st_dev),
            file_index=str(before.st_ino),
            spool_volume_serial=str(sealed.st_dev),
            spool_file_index=str(sealed.st_ino),
            spool_mtime_ns=int(sealed.st_mtime_ns),
            source_sha256=digest.hexdigest(),
            kernel32=None,
            handle=spool_fd,
        )
        spool_fd = None
    except Exception:
        if spool_fd is not None:
            os.close(spool_fd)
        if spool_path is not None:
            discard_spool(spool_path)
        raise
    finally:
        os.close(descriptor)
    return snapshot


def require_current_source(snapshot) -> None:
    try:
        info = os.lstat(snapshot.final_path)
    except FileNotFoundError:
        raise ContractError("source is stale") from None
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or str(info.st_dev) != snapshot.volume_serial
        or str(info.st_ino) != snapshot.file_index
        or info.st_size != snapshot.size
        or info.st_mtime_ns != snapshot.mtime_ns
    ):
        raise ContractError("source is stale")


def spool_intact(snapshot) -> None:
    info = os.fstat(snapshot._handle)
    if (
        str(info.st_dev) != snapshot.spool_volume_serial
        or str(info.st_ino) != snapshot.spool_file_index
        or info.st_size != snapshot.size
        or info.st_mtime_ns != snapshot.spool_mtime_ns
    ):
        raise ContractError("controlled snapshot spool is not intact")


def read_fd(descriptor: int, offset: int, limit: int, chunk_size: int):
    os.lseek(descriptor, offset, os.SEEK_SET)
    remaining = limit
    while remaining:
        payload = os.read(descriptor, min(chunk_size, remaining))
        if not payload:
            break
        remaining -= len(payload)
        yield payload


def discard_spool(path: str) -> None:
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        Path(path).unlink(missing_ok=True)
    except OSError:
        return


def _open_nofollow(path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(path, flags)
    except OSError as exc:
        raise ContractError("source path could not be opened") from exc


def _require_regular_match(path: Path, opened: os.stat_result) -> None:
    listed = os.lstat(path)
    if (
        stat.S_ISLNK(listed.st_mode)
        or not stat.S_ISREG(opened.st_mode)
        or _identity(opened) != _identity(listed)
    ):
        raise ContractError("opened handle is a reparse point")


def _directly_under(parent: Path, child: Path) -> bool:
    parent_real = os.path.realpath(parent)
    child_real = os.path.realpath(child)
    return os.path.dirname(child_real) == parent_real and os.path.basename(child_real) == child.name


def _under(root: Path, child: Path) -> bool:
    root_real = os.path.realpath(root)
    child_real = os.path.realpath(child)
    return child_real == root_real or child_real.startswith(root_real + os.sep)


def _lstat(path: str | Path) -> os.stat_result:
    try:
        return os.lstat(path)
    except OSError as exc:
        raise ContractError("source root could not be opened") from exc


def _identity(info: os.stat_result) -> tuple[int, int]:
    return int(info.st_dev), int(info.st_ino)


def _hash_fd(descriptor: int) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    os.lseek(descriptor, 0, os.SEEK_SET)
    while True:
        payload = os.read(descriptor, _STREAM_CHUNK)
        if not payload:
            return digest.hexdigest(), size
        digest.update(payload)
        size += len(payload)
