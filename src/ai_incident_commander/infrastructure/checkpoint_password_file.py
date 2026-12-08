"""Secure file-backed credentials for the PostgreSQL checkpoint runtime."""

import os
import stat
from contextlib import ExitStack
from pathlib import Path

from pydantic import SecretStr

from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfigurationError,
)

_MAX_PASSWORD_BYTES = 1024


def _validate_directory(fd: int, uid: int) -> None:
    metadata = os.fstat(fd)
    mode = stat.S_IMODE(metadata.st_mode)

    if metadata.st_uid not in (0, uid):
        raise DatabaseConfigurationError("Untrusted password directory owner.")

    if mode & 0o022 and not (metadata.st_uid == 0 and mode & stat.S_ISVTX):
        raise DatabaseConfigurationError("Unsafe password directory permissions.")


def _read_bounded(fd: int) -> bytes:
    data = bytearray()

    while len(data) < _MAX_PASSWORD_BYTES + 2:
        chunk = os.read(fd, _MAX_PASSWORD_BYTES + 2 - len(data))
        if not chunk:
            break
        data.extend(chunk)

    return bytes(data)


def read_checkpoint_password(path: Path) -> SecretStr:
    """Read a runtime-owned secret on Linux without following symbolic links."""
    if (
        not isinstance(path, Path)
        or path.anchor != "/"
        or len(path.parts) < 2
        or ".." in path.parts
        or not str(path).isprintable()
    ):
        raise DatabaseConfigurationError("Invalid checkpoint password file path.")

    try:
        uid = os.geteuid()
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

        with ExitStack() as stack:
            parent_fd = os.open("/", directory_flags)
            stack.callback(os.close, parent_fd)
            _validate_directory(parent_fd, uid)

            for component in path.parts[1:-1]:
                parent_fd = os.open(component, directory_flags, dir_fd=parent_fd)
                stack.callback(os.close, parent_fd)
                _validate_directory(parent_fd, uid)

            fd = os.open(
                path.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY,
                dir_fd=parent_fd,
            )
            stack.callback(os.close, fd)

            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode):
                raise DatabaseConfigurationError("Password file must be a regular file.")

            if metadata.st_uid != uid:
                raise DatabaseConfigurationError("Password file must be owned by runtime user.")

            if stat.S_IMODE(metadata.st_mode) not in (0o400, 0o600):
                raise DatabaseConfigurationError("Unsafe password file permissions.")

            if metadata.st_nlink != 1:
                raise DatabaseConfigurationError("Password file must have exactly one hard link.")

            if not 1 <= metadata.st_size <= _MAX_PASSWORD_BYTES + 1:
                raise DatabaseConfigurationError("Invalid password file size.")

            data = _read_bounded(fd)

    except OSError:
        raise DatabaseConfigurationError(
            "Unable to read checkpoint password file securely."
        ) from None

    password = data.removesuffix(b"\n")

    if not 1 <= len(password) <= _MAX_PASSWORD_BYTES:
        raise DatabaseConfigurationError("Invalid checkpoint password length.")

    if not all(33 <= byte <= 126 for byte in password):
        raise DatabaseConfigurationError("Invalid checkpoint password characters.")

    return SecretStr(password.decode("ascii"))
