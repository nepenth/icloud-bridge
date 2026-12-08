"""Filesystem locations and symlink-safe private file I/O. Everything lives under $XDG_CONFIG_HOME/icp."""

from __future__ import annotations

import json
import os
import secrets
import stat
from pathlib import Path

MAX_SECRET_FILE_BYTES = 16 * 1024 * 1024  # 16 MiB cap for local encrypted files


def _check_safe_dir(d: Path) -> None:
    st = os.lstat(d)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"refusing non-directory or symlinked config dir: {d}")
    if st.st_uid != os.getuid():
        raise PermissionError(f"config dir {d} is not owned by current user")
    if st.st_mode & 0o077:
        os.chmod(d, 0o700)


def config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    d = Path(base) / "icp"
    if d.exists() or d.is_symlink():
        _check_safe_dir(d)
    else:
        d.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            _check_safe_dir(d)
    return d


def write_private_atomic(path: Path, data: bytes) -> None:
    """Atomically write `data` to `path` with mode 0600 from creation, refusing symlinks."""
    parent = path.parent
    if not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise PermissionError(f"refusing to write through symlink: {path}")

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    tmp: Path | None = None
    for _ in range(16):
        candidate = parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, flags, 0o600)
            tmp = candidate
            break
        except FileExistsError:
            continue
    if tmp is None:
        raise OSError(f"could not allocate temp file for {path}")

    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def read_private_bytes(path: Path, *, max_bytes: int = MAX_SECRET_FILE_BYTES,
                       require_private_mode: bool = True) -> bytes:
    """Read a regular, non-symlink file owned by the current user with bounded size."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"refusing non-regular file: {path}")
        if st.st_uid != os.getuid():
            raise PermissionError(f"file {path} is not owned by current user")
        if require_private_mode and (st.st_mode & 0o077):
            raise PermissionError(
                f"refusing to read {path}: mode {oct(st.st_mode & 0o777)} is wider than 0600"
            )
        if st.st_size > max_bytes:
            raise ValueError(f"file {path} exceeds maximum allowed size ({max_bytes} bytes)")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"file {path} exceeds maximum allowed size ({max_bytes} bytes)")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def shred_and_unlink(path: Path) -> bool:
    """Best-effort overwrite a regular non-symlink file with zeros before unlinking."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        path.unlink(missing_ok=True)
        return True
    try:
        flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(path, flags)
        try:
            remaining = min(st.st_size, MAX_SECRET_FILE_BYTES)
            chunk = b"\x00" * 65536
            while remaining > 0:
                n = min(remaining, len(chunk))
                os.write(fd, chunk[:n])
                remaining -= n
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass
    path.unlink(missing_ok=True)
    return True


def config_file() -> Path:
    return config_dir() / "config.json"


def load_config() -> dict:
    """Read optional user config (~/.config/icp/config.json) safely without creating dirs."""
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    f = Path(base) / "icp" / "config.json"
    if not f.exists():
        return {}
    try:
        raw = read_private_bytes(f, max_bytes=64 * 1024, require_private_mode=False)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_config(data: dict) -> None:
    write_private_atomic(config_file(), (json.dumps(data, indent=2) + "\n").encode("utf-8"))


def device_file() -> Path:
    return config_dir() / "device.json"


def session_file() -> Path:
    return config_dir() / "session.enc"


def fallback_key_file() -> Path:
    return config_dir() / "master.key"


def vault_file() -> Path:
    return config_dir() / "vault.enc"


def aliases_file() -> Path:
    return config_dir() / "aliases.enc"


def bookmarks_file() -> Path:
    return config_dir() / "bookmarks.enc"


def bookmark_sync_state_file() -> Path:
    return config_dir() / "bookmark_sync_state.enc"


def backup_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    d = Path(base) / "icloud-bridge" / "backups"
    if d.exists() or d.is_symlink():
        _check_safe_dir(d)
    else:
        d.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            _check_safe_dir(d)
    return d


def sync_lock_file() -> Path:
    return config_dir() / "sync.lock"


def sync_attempt_file() -> Path:
    return config_dir() / "sync.attempt"
