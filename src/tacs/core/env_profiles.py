# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Authoritative built-in environment profiles for local and batch scans.

The eight profile identifiers name ABI, ``time_t`` width, and signedness only.
They do not establish the C library, operating system, compiler, time64 entry
points, or ``_TIME_BITS`` support of a real platform. Generated configurations
leave those details unknown and are accepted only after the shared Issue #75
validation contract.
"""

from __future__ import annotations

from typing import Any

from tacs.core.config_validator import ConfigValidator
from tacs.core.env_capabilities import UNKNOWN_SETTING, time64_suffix
from tacs.core.env_config_validation import (
    EnvironmentConfigValidationError,
    prepare_environment_config,
)

VALID_CONFIG_IDS = frozenset(ConfigValidator.VALID_CONFIGS)

# Presentation order is derived from catalog ABI properties: ABI, then
# signedness, then time_t width. The identifier tuple is not a second catalog.
_ABI_LISTING_ORDER = {"ILP32": 0, "LP64": 1}
_SIGNEDNESS_LISTING_ORDER = {"signed": 0, "unsigned": 1}


def _profile_listing_key(config_id: str) -> tuple[int, int, int, str]:
    info = ConfigValidator.VALID_CONFIGS[config_id]
    return (
        _ABI_LISTING_ORDER[info["hardware_model"]],
        _SIGNEDNESS_LISTING_ORDER[info["time_t_signed"]],
        int(info["time_t_size_bits"]),
        config_id,
    )


PROFILE_LISTING_ORDER: tuple[str, ...] = tuple(
    sorted(VALID_CONFIG_IDS, key=_profile_listing_key)
)

if len(PROFILE_LISTING_ORDER) != len(VALID_CONFIG_IDS):
    raise RuntimeError("built-in profile listing does not match the authoritative catalog")


class UnknownConfigIdError(ValueError):
    """Raised when a caller names a profile that is not in the catalog."""


def supported_config_ids() -> tuple[str, ...]:
    """Return the supported profile identifiers in listing order."""
    return PROFILE_LISTING_ORDER


def _accepted_ids_text() -> str:
    return ", ".join(PROFILE_LISTING_ORDER)


def unknown_config_id_message(config_id: object, *, option: str = "--config-id") -> str:
    """Return a bounded diagnostic for a rejected profile identifier.

    Exact catalog identifiers may be named. Arbitrary, empty, oversized, or
    credential-like supplied values are not repeated.
    """
    accepted = _accepted_ids_text()
    if isinstance(config_id, str) and config_id in VALID_CONFIG_IDS:
        return (
            f"unknown {option} {config_id!r}. "
            f"Supported ids: {accepted}. See tacs configs."
        )
    if isinstance(config_id, str) and config_id == "":
        return (
            f"empty {option} is not a supported profile. "
            f"Supported ids: {accepted}. See tacs configs."
        )
    if isinstance(config_id, str) and config_id.strip() == "":
        return (
            f"whitespace-only {option} is not a supported profile. "
            f"Supported ids: {accepted}. See tacs configs."
        )
    return (
        f"unknown {option}. "
        f"Supported ids: {accepted}. See tacs configs."
    )


def require_config_id(config_id: object, *, option: str = "--config-id") -> str:
    """Return ``config_id`` when it is an exact supported profile identifier."""
    if not isinstance(config_id, str) or config_id not in VALID_CONFIG_IDS:
        raise UnknownConfigIdError(unknown_config_id_message(config_id, option=option))
    return config_id


def config_id_to_env_json(config_id: str) -> dict[str, Any]:
    """Build an environment config payload from a compact config id.

    ABI properties come from ``ConfigValidator.VALID_CONFIGS``. Platform details
    the id does not imply (C library, OS/RTOS, time64 entry points, _TIME_BITS
    support) are left unspecified or unknown rather than guessed, because this
    payload is loaded by the pipeline and reaches the I/O analyzer and LLM
    prompts.

    The historical batch converter accepted a stripped, case-folded identifier.
    That normalization is preserved here so existing batch callers keep the same
    generated documents. CLI profile selection requires an exact identifier
    before calling this function.
    """
    if not isinstance(config_id, str):
        raise ValueError("invalid config id")
    normalized_id = config_id.strip().lower()
    info = ConfigValidator.VALID_CONFIGS.get(normalized_id)
    if info is None:
        raise ValueError("invalid config id")

    hardware_model = info["hardware_model"]
    time_t_size_bits = int(info["time_t_size_bits"])
    signedness = info["time_t_signed"]
    description = info.get(
        "description", f"{hardware_model} with {signedness} {time_t_size_bits}-bit time_t"
    )

    return {
        "config_id": normalized_id,
        "hardware_model": hardware_model,
        "time_t_size_bits": time_t_size_bits,
        "time_t_signed": signedness,
        # A config id names an ABI, and an ABI ships no entry points: a 64-bit
        # time_t does not put time64 variants in the C library, and nothing here
        # says whether that library honours _TIME_BITS. Recording false would
        # report a library nobody inspected as lacking features nobody checked.
        "time64_functions_available": None,
        "d_time_bits_supported": None,
        "d_time_bits_setting": UNKNOWN_SETTING,
        "c_library": "other",
        "c_library_other_text": "unspecified (derived from config id)",
        "os_or_rtos": "unspecified",
        "notes": (
            f"{description}. Derived from config id {normalized_id}; "
            "C library, OS/RTOS, time64 entry points and _TIME_BITS support are "
            "not established by the config id."
        ),
        "scenario_hint": (
            f"{hardware_model}-{time_t_size_bits}bit-{signedness}"
            f"-time64_{time64_suffix(None)}"
        ),
        "mitigation_path": "upgrade_env" if time_t_size_bits == 32 else None,
    }


def validated_profile_config(config_id: str) -> dict[str, Any]:
    """Generate a built-in profile and accept it only through Issue #75 validation."""
    exact_id = require_config_id(config_id)
    generated = config_id_to_env_json(exact_id)
    try:
        effective = prepare_environment_config(generated)
    except EnvironmentConfigValidationError as exc:
        raise EnvironmentConfigValidationError(
            [f"built-in profile {exact_id} failed environment validation: {exc}"]
        ) from exc
    if effective.get("config_id") != exact_id:
        raise EnvironmentConfigValidationError(
            f"built-in profile {exact_id} failed environment validation: "
            "effective config_id does not match the selected profile"
        )
    return effective


def format_profile_listing() -> str:
    """Return the human-readable ``tacs configs`` listing."""
    lines = [
        "Built-in environment profiles",
        "",
        "These identifiers select analysis assumptions for one target per invocation.",
        "They are not verified configurations of a particular operating system,",
        "processor, compiler, or deployed platform. Unspecified platform details",
        "remain unknown, including C library, OS/RTOS, time64 entry points, and",
        "_TIME_BITS support.",
        "",
        f"{'Configuration ID':<26} {'ABI':<6} {'time_t':<8} Signedness",
    ]
    for config_id in PROFILE_LISTING_ORDER:
        info = ConfigValidator.VALID_CONFIGS[config_id]
        width = f"{info['time_t_size_bits']}-bit"
        lines.append(
            f"{config_id:<26} {info['hardware_model']:<6} {width:<8} {info['time_t_signed']}"
        )
        description = info.get("description")
        if description:
            lines.append(f"  {description}")
    lines.extend(
        [
            "",
            "Select one profile with tacs scan --config-id ID or tacs repos --config-id ID.",
            "A custom JSON file remains available through tacs scan --env-config.",
            "The two local options cannot be combined. Multiple profiles in one",
            "invocation are not supported.",
        ]
    )
    return "\n".join(lines) + "\n"
