"""Security tests for file-backed checkpoint credentials."""

import os
import stat
from pathlib import Path

import pytest

from ai_incident_commander.infrastructure.checkpoint_password_file import (
    read_checkpoint_password,
)
from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfigurationError,
)


def _secret_file(directory: Path, content: bytes = b"synthetic-password") -> Path:
    path = directory / "password"
    path.write_bytes(content)
    path.chmod(0o600)
    return path


@pytest.mark.parametrize("mode", [0o400, 0o600])
@pytest.mark.parametrize("ending", [b"", b"\n"])
def test_reads_private_secret(tmp_path: Path, mode: int, ending: bytes) -> None:
    path = _secret_file(tmp_path, b"synthetic-password" + ending)
    path.chmod(mode)

    secret = read_checkpoint_password(path)

    assert secret.get_secret_value() == "synthetic-password"
    assert "synthetic-password" not in repr(secret)
    assert "synthetic-password" not in str(secret)


@pytest.mark.parametrize("mode", [0o000, 0o440, 0o644, 0o660, 0o700, 0o4600])
def test_rejects_unsafe_file_permissions(tmp_path: Path, mode: int) -> None:
    path = _secret_file(tmp_path)
    path.chmod(mode)

    with pytest.raises(DatabaseConfigurationError):
        read_checkpoint_password(path)


@pytest.mark.parametrize(
    "content",
    [b"", b"\n", b"a\n\n", b"a\r\n", b"a b", b" a", b"a ", b"a\x00b", b"\xff", b"x" * 1025],
)
def test_rejects_invalid_content(tmp_path: Path, content: bytes) -> None:
    path = _secret_file(tmp_path, content)

    with pytest.raises(DatabaseConfigurationError):
        read_checkpoint_password(path)


def test_accepts_maximum_length(tmp_path: Path) -> None:
    path = _secret_file(tmp_path, b"x" * 1024 + b"\n")

    assert read_checkpoint_password(path).get_secret_value() == "x" * 1024


def test_rejects_file_symlink(tmp_path: Path) -> None:
    target = _secret_file(tmp_path)
    link = tmp_path / "alias"
    link.symlink_to(target)

    with pytest.raises(DatabaseConfigurationError):
        read_checkpoint_password(link)


def test_rejects_directory_symlink(tmp_path: Path) -> None:
    directory = tmp_path / "real"
    directory.mkdir()
    _secret_file(directory)
    alias = tmp_path / "alias"
    alias.symlink_to(directory, target_is_directory=True)

    with pytest.raises(DatabaseConfigurationError):
        read_checkpoint_password(alias / "password")


def test_rejects_writable_parent(tmp_path: Path) -> None:
    directory = tmp_path / "unsafe"
    directory.mkdir()
    directory.chmod(0o777)
    path = _secret_file(directory)

    with pytest.raises(DatabaseConfigurationError, match="directory permissions"):
        read_checkpoint_password(path)


def test_rejects_hard_link(tmp_path: Path) -> None:
    path = _secret_file(tmp_path)
    os.link(path, tmp_path / "alias")

    with pytest.raises(DatabaseConfigurationError, match="hard link"):
        read_checkpoint_password(path)


def test_rejects_fifo_without_reader(tmp_path: Path) -> None:
    path = tmp_path / "fifo"
    os.mkfifo(path, 0o600)

    with pytest.raises(DatabaseConfigurationError, match="regular file"):
        read_checkpoint_password(path)


def test_rejects_directory_as_secret(tmp_path: Path) -> None:
    with pytest.raises(DatabaseConfigurationError, match="regular file"):
        read_checkpoint_password(tmp_path)


@pytest.mark.parametrize("path", [Path("password"), Path("/"), Path("/tmp/../password")])
def test_rejects_invalid_path(path: Path) -> None:
    with pytest.raises(DatabaseConfigurationError, match="file path"):
        read_checkpoint_password(path)


def test_missing_file_does_not_expose_path(tmp_path: Path) -> None:
    canary = "synthetic-sensitive-path"
    with pytest.raises(DatabaseConfigurationError) as error:
        read_checkpoint_password(tmp_path / canary)

    assert canary not in str(error.value)
    assert canary not in repr(error.value)


def test_rejects_wrong_owner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _secret_file(tmp_path)
    original_fstat = os.fstat

    def fake_fstat(fd: int) -> os.stat_result:
        metadata = original_fstat(fd)
        if stat.S_ISREG(metadata.st_mode):
            values = list(metadata)
            values[4] = os.geteuid() + 1
            return os.stat_result(values)
        return metadata

    monkeypatch.setattr(os, "fstat", fake_fstat)

    with pytest.raises(DatabaseConfigurationError, match="owned by runtime"):
        read_checkpoint_password(path)


def test_reads_replacement_on_next_call(tmp_path: Path) -> None:
    path = _secret_file(tmp_path)
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"synthetic-rotated-password")
    replacement.chmod(0o600)

    assert read_checkpoint_password(path).get_secret_value() == "synthetic-password"
    replacement.replace(path)
    assert read_checkpoint_password(path).get_secret_value() == "synthetic-rotated-password"


def test_reads_open_inode_during_atomic_replacement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _secret_file(tmp_path)
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"synthetic-rotated-password")
    replacement.chmod(0o600)
    original_read = os.read
    replaced = False

    def replace_before_read(fd: int, size: int) -> bytes:
        nonlocal replaced
        if not replaced:
            replacement.replace(path)
            replaced = True
        return original_read(fd, size)

    monkeypatch.setattr(os, "read", replace_before_read)

    assert read_checkpoint_password(path).get_secret_value() == "synthetic-password"
    assert replaced
    assert read_checkpoint_password(path).get_secret_value() == "synthetic-rotated-password"


def test_rejects_file_growth_after_metadata_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _secret_file(tmp_path)
    original_read = os.read

    def grow_before_read(fd: int, size: int) -> bytes:
        path.write_bytes(b"x" * 2048)
        return original_read(fd, size)

    monkeypatch.setattr(os, "read", grow_before_read)

    with pytest.raises(DatabaseConfigurationError, match="password length"):
        read_checkpoint_password(path)
