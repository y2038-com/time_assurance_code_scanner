# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Shared environment-configuration validation for scans and the env wizard.

Raw input is checked before any normalization. The only accepted normalization
is rewriting an integral JSON width such as ``32.0`` to the integer ``32``.
Enumeration case is not rewritten. The effective configuration is what analysis
and the canonical report consume.
"""

from __future__ import annotations

import json
import math
import re
from importlib import resources
from typing import Any

import jsonschema
from jsonschema import Draft7Validator

from tacs.core.config_validator import ConfigValidator
from tacs.core.env_capabilities import capability_of, time64_suffix

#: Scenario-hint grammar published by environment.schema.json.
#: ``(?![\\s\\S])`` requires the end of the string. A trailing ``$`` is not
#: enough: Python's ``re`` lets ``$`` match before a final newline.
SCENARIO_HINT_RE = re.compile(
    r"^(ILP32|LP64)-(32|64)bit"
    r"(?:-(signed|unsigned))?"
    r"(?:-time64_(yes|no|unknown))?"
    r"(?:-(N/A|_TIME_BITS_(32|64|not_set|unknown)))?"
    r"(?![\s\S])"
)

_TIME_BITS_TAIL = {
    "32": "32",
    "64": "64",
    "not_set": "not_set",
    "unknown": "unknown",
}

#: Keep diagnostics bounded when a document fails many rules at once.
_MAX_ERRORS = 12
_MAX_ERROR_LENGTH = 240


class EnvironmentConfigValidationError(ValueError):
    """Raised when a supplied environment configuration is not acceptable."""

    def __init__(self, errors: list[str]):
        self.errors = _bound_errors(errors)
        super().__init__("; ".join(self.errors))


def load_environment_schema() -> dict[str, Any]:
    """Load the packaged environment schema from the installed distribution."""
    resource = resources.files("envui").joinpath("schemas/environment.schema.json")
    with resource.open("r", encoding="utf-8") as handle:
        schema = json.load(handle)
    if not isinstance(schema, dict):
        raise EnvironmentConfigValidationError(
            ["packaged environment schema is not a JSON object"]
        )
    return schema


def _reject_nonfinite_token(value: str) -> None:
    raise ValueError("non-finite JSON number")


def _parse_finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("non-finite JSON number")
    return number


def _bound_errors(errors: list[str]) -> list[str]:
    bounded: list[str] = []
    for error in errors:
        text = error if len(error) <= _MAX_ERROR_LENGTH else error[: _MAX_ERROR_LENGTH - 3] + "..."
        bounded.append(text)
        if len(bounded) == _MAX_ERRORS:
            omitted = len(errors) - _MAX_ERRORS
            if omitted > 0:
                bounded.append(
                    f"configuration: {omitted} additional validation errors omitted"
                )
            break
    return bounded


def _field_path(error: jsonschema.ValidationError) -> str:
    parts = [str(part) for part in error.absolute_path]
    return ".".join(parts) if parts else "configuration"


def _format_schema_error(error: jsonschema.ValidationError) -> str:
    """Describe a schema failure without repeating the supplied value."""
    field = _field_path(error)
    rule = error.validator
    expected = error.validator_value

    if rule == "required":
        missing = None
        if isinstance(error.instance, dict) and isinstance(expected, list):
            for key in expected:
                if key not in error.instance and error.message == f"'{key}' is a required property":
                    missing = key
                    break
        if missing is None:
            return f"{field}: a required field is missing"
        return f"{field}: missing required field {missing}"
    if rule == "type":
        if isinstance(expected, list):
            names = " or ".join(str(item) for item in expected)
        else:
            names = str(expected)
        return f"{field}: must be of type {names}"
    if rule == "enum":
        allowed = ", ".join(repr(item) for item in expected)
        return f"{field}: must be one of [{allowed}]"
    if rule == "const":
        return f"{field}: must equal the required value"
    if rule == "pattern":
        return f"{field}: must match the required pattern"
    if rule == "minLength":
        return f"{field}: must contain at least {expected} character"
    if rule == "additionalProperties":
        return f"{field}: contains a property that is not allowed"
    return f"{field}: failed the {rule} constraint"


def load_environment_config_file(path: str) -> dict[str, Any]:
    """Read a configuration file without coercing field values."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            config = json.load(
                handle,
                parse_constant=_reject_nonfinite_token,
                parse_float=_parse_finite_float,
            )
    except OSError as exc:
        raise EnvironmentConfigValidationError(
            [f"Cannot read environment config {path}: {exc}"]
        ) from exc
    except json.JSONDecodeError as exc:
        raise EnvironmentConfigValidationError(
            [f"Environment config {path} is not valid JSON: {exc.msg}"]
        ) from exc
    except ValueError as exc:
        raise EnvironmentConfigValidationError(
            [f"Environment config {path} is not valid JSON: non-finite JSON number"]
        ) from exc

    if not isinstance(config, dict):
        raise EnvironmentConfigValidationError(
            [
                f"Environment config {path} must hold a JSON object, "
                f"found {type(config).__name__}"
            ]
        )
    return config


def _schema_errors(config: dict[str, Any]) -> list[str]:
    validator = Draft7Validator(load_environment_schema())
    errors: list[str] = []
    for error in sorted(validator.iter_errors(config), key=lambda item: list(item.absolute_path)):
        errors.append(_format_schema_error(error))
    return errors


def _nonfinite_errors(value: Any, path: str = "configuration") -> list[str]:
    """Reject non-finite numbers anywhere in the document, including extra keys."""
    if isinstance(value, float) and not math.isfinite(value):
        return [f"{path}: must be a finite number"]
    errors: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            child = str(key) if path == "configuration" else f"{path}.{key}"
            errors.extend(_nonfinite_errors(item, child))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            errors.extend(_nonfinite_errors(item, f"{path}.{index}"))
    return errors


def _integral_width(value: Any) -> int | None:
    """Return 32 or 64 for an accepted integral width, else None.

    Booleans are rejected even though ``bool`` is a subclass of ``int``.
    Strings are not coerced. Fractional and non-finite numbers are rejected.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and (not math.isfinite(value) or not value.is_integer()):
        return None
    width = int(value)
    if width in (32, 64) and value == width:
        return width
    return None


def requires_mitigation(config: dict[str, Any]) -> bool:
    """Whether the ABI facts require a mitigation path.

    The documented requirement applies to ILP32 with a signed 32-bit ``time_t``
    when time64 availability is false or unknown. It does not apply to every
    32-bit configuration. A mitigation path records a declared response to that
    risk; it does not confirm that the risk is resolved.
    """
    width = _integral_width(config.get("time_t_size_bits"))
    if config.get("hardware_model") != "ILP32":
        return False
    if width != 32 or config.get("time_t_signed") != "signed":
        return False
    return capability_of(config, "time64_functions_available") is not True


def derive_scenario_hint(config: dict[str, Any]) -> str | None:
    """Derive a descriptive hint when the effective facts are sufficient.

    LP64 with a 32-bit ``time_t`` includes the actual width. The older
    ``LP64-64bit-N/A`` form remains acceptable as a supplied hint only when the
    width really is 64.
    """
    model = config.get("hardware_model")
    width = _integral_width(config.get("time_t_size_bits"))
    signed = config.get("time_t_signed")
    if model not in {"ILP32", "LP64"} or width not in {32, 64}:
        return None
    if signed not in {"signed", "unsigned"}:
        return None
    suffix = time64_suffix(config.get("time64_functions_available"))
    if model == "LP64" and width == 64:
        return "LP64-64bit-N/A"
    if model == "ILP32" and width == 64:
        return "ILP32-64bit-N/A"
    return f"{model}-{width}bit-{signed}-time64_{suffix}"


def _hint_errors(config: dict[str, Any]) -> list[str]:
    if "scenario_hint" not in config or config.get("scenario_hint") is None:
        return []
    hint = config.get("scenario_hint")
    if not isinstance(hint, str):
        return ["scenario_hint: must be a string"]
    match = SCENARIO_HINT_RE.fullmatch(hint)
    if match is None:
        # A failed complete-string match is itself a validation failure.
        # Do not assume the schema already reported it.
        return ["scenario_hint: must match the published scenario hint grammar"]

    errors: list[str] = []
    model, bits, signed, time64, _tail, time_bits = match.groups()
    width = _integral_width(config.get("time_t_size_bits"))
    if model != config.get("hardware_model"):
        errors.append(
            "scenario_hint: hardware model contradicts hardware_model"
        )
    if width is not None and int(bits) != width:
        errors.append("scenario_hint: time_t width contradicts time_t_size_bits")
    if signed is not None and signed != config.get("time_t_signed"):
        errors.append("scenario_hint: signedness contradicts time_t_signed")
    if time64 is not None:
        actual = capability_of(config, "time64_functions_available")
        expected = {"yes": True, "no": False, "unknown": None}[time64]
        if actual is not expected:
            errors.append(
                "scenario_hint: time64 availability contradicts "
                "time64_functions_available"
            )
    if time_bits is not None:
        setting = config.get("d_time_bits_setting")
        if setting != _TIME_BITS_TAIL[time_bits]:
            errors.append(
                "scenario_hint: _TIME_BITS setting contradicts d_time_bits_setting"
            )
    return errors


def _other_library_errors(config: dict[str, Any]) -> list[str]:
    if config.get("c_library") != "other":
        return []
    text = config.get("c_library_other_text")
    if not isinstance(text, str) or not text.strip():
        return [
            "c_library_other_text: must be a nonblank string when c_library is other"
        ]
    return []


def _config_id_errors(config: dict[str, Any]) -> list[str]:
    if "config_id" not in config:
        return []
    supplied = config.get("config_id")
    derived = ConfigValidator.get_config_id(
        {
            "hardware_model": config.get("hardware_model"),
            "time_t_size_bits": _integral_width(config.get("time_t_size_bits")),
            "time_t_signed": config.get("time_t_signed"),
        }
    )
    if not isinstance(supplied, str) or not supplied or supplied != derived:
        return [
            "config_id: must match the identity derived from "
            "hardware_model, time_t_signed, and time_t_size_bits"
        ]
    return []


def _semantic_errors(config: dict[str, Any]) -> list[str]:
    """Checks that the JSON schema cannot express reliably on its own."""
    errors: list[str] = []

    width = config.get("time_t_size_bits")
    if "time_t_size_bits" in config and _integral_width(width) is None:
        errors.append(
            "time_t_size_bits: must be the integer 32 or 64, "
            "or an integral JSON number equal to 32 or 64"
        )

    if requires_mitigation(config):
        mitigation = config.get("mitigation_path")
        if mitigation not in {"upgrade_env", "stay_and_patch"}:
            errors.append(
                "mitigation_path: required for ILP32 with signed 32-bit time_t "
                "when time64 availability is false or unknown"
            )

    errors.extend(_other_library_errors(config))
    errors.extend(_hint_errors(config))
    errors.extend(_config_id_errors(config))
    return errors


def collect_environment_config_errors(config: Any) -> list[str]:
    """Return every raw schema and semantic error, without applying the diagnostic bound."""
    if not isinstance(config, dict):
        return [f"configuration: must be a JSON object, found {type(config).__name__}"]

    errors = _nonfinite_errors(config)
    schema_errors = _schema_errors(config)
    errors.extend(schema_errors)
    # Semantic checks that need canonical ABI facts run only after the schema
    # has accepted those fields. Non-finite rejection is independent of that
    # gate, because additional properties are otherwise unconstrained.
    if not schema_errors:
        errors.extend(_semantic_errors(config))
    return errors


def bound_environment_config_errors(errors: list[str]) -> list[str]:
    """Apply the public diagnostic count and length limits."""
    return _bound_errors(errors)


def environment_config_errors(config: Any) -> list[str]:
    """Return bounded raw schema errors and semantic errors without normalizing."""
    return bound_environment_config_errors(collect_environment_config_errors(config))


def prepare_environment_config(config: dict[str, Any]) -> dict[str, Any]:
    """Validate raw input and return the effective configuration.

    Raises EnvironmentConfigValidationError before any analysis consumer sees
    the configuration.
    """
    errors = environment_config_errors(config)
    if errors:
        raise EnvironmentConfigValidationError(errors)

    effective = dict(config)
    width = _integral_width(effective.get("time_t_size_bits"))
    if width is None:
        raise EnvironmentConfigValidationError(
            ["time_t_size_bits: must be the integer 32 or 64"]
        )
    effective["time_t_size_bits"] = width

    config_id = ConfigValidator.get_config_id(effective)
    if not config_id:
        raise EnvironmentConfigValidationError(
            ["configuration: ABI fields do not identify a supported target"]
        )
    effective["config_id"] = config_id

    hint = effective.get("scenario_hint") if "scenario_hint" in effective else None
    if "scenario_hint" not in effective or hint is None or hint == "":
        derived_hint = derive_scenario_hint(effective)
        if derived_hint is not None:
            effective["scenario_hint"] = derived_hint

    # The effective document must independently satisfy the published schema
    # and the semantic checks after the bounded width normalization.
    effective_errors = environment_config_errors(effective)
    if effective_errors:
        raise EnvironmentConfigValidationError(effective_errors)
    if _nonfinite_errors(effective):
        raise EnvironmentConfigValidationError(_nonfinite_errors(effective))
    return effective
