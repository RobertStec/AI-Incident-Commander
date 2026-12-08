"""Shared, connection-free validation for checkpoint configuration models."""

import os
import re
from ipaddress import ip_address
from pathlib import Path

from ai_incident_commander.infrastructure.database_config import (
    DatabaseConfigurationError,
)

_DNS_LABEL_PATTERN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def is_valid_checkpoint_host(value: str) -> bool:
    """Accept one TCP endpoint without socket paths or host lists."""
    if not isinstance(value, str) or not value:
        return False

    if len(value) > 253 or not value.isascii():
        return False

    if "%" in value:
        return False

    try:
        ip_address(value)
    except ValueError:
        pass
    else:
        return True

    return all(_DNS_LABEL_PATTERN.fullmatch(label) is not None for label in value.split("."))


def validate_checkpoint_absolute_path(value: Path, *, field_name: str) -> None:
    if not isinstance(value, Path) or not value.is_absolute() or not str(value).isprintable():
        raise DatabaseConfigurationError(f"{field_name} must be an absolute filesystem path.")


def required_checkpoint_environment_value(name: str, *, prefix: str) -> str:
    variable_name = f"{prefix}{name}"
    value = os.environ.get(variable_name)

    if value is None or not value:
        raise DatabaseConfigurationError(f"{variable_name} environment variable is required.")

    if value != value.strip() or not value.isprintable():
        raise DatabaseConfigurationError(
            f"{variable_name} contains invalid whitespace or characters."
        )

    return value


def required_checkpoint_environment_integer(name: str, *, prefix: str) -> int:
    value = required_checkpoint_environment_value(name, prefix=prefix)

    if re.fullmatch(r"[0-9]{1,5}", value) is None:
        raise DatabaseConfigurationError(f"{prefix}{name} must be a decimal integer.")

    return int(value)


def is_valid_checkpoint_database(value: str) -> bool:
    """Accept a single conventional PostgreSQL database identifier."""
    return (
        isinstance(value, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", value) is not None
    )
