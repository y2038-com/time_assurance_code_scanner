# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Consistent field-safety policy for SARIF export.

Identity-bearing values are rejected when they cannot be preserved exactly.
Human-readable messages may be bounded while preserving assessment status and
the primary assurance qualification sentence.

Credential-like content heuristics are intentionally narrow (common header /
query-style markers and userinfo URLs). They are **not** a general-purpose
secret scanner and may both miss secrets and rarely flag unusual legitimate
symbols that embed those markers.
"""

from __future__ import annotations

import math
import re
from typing import Any

from report_renderer.sarif.errors import SarifExportError

# Identity / structural limits (reject when exceeded; never silent truncate).
LIMIT_CANDIDATE_ID = 512
LIMIT_ASSESSMENT_ID = 512
LIMIT_FUNCTION_ID = 512
LIMIT_RULE_ID = 128
LIMIT_SYMBOL = 512
LIMIT_DISCOVERY_METHOD = 64
LIMIT_ARTIFACT_URI = 2048
LIMIT_PROVIDER = 64
LIMIT_MODEL = 64
LIMIT_REASONING = 32
LIMIT_ANALYSIS_MODE = 64
LIMIT_RISK = 32
LIMIT_CONFIG_ID = 128
LIMIT_HARDWARE_MODEL = 64
LIMIT_TIME_T_SIGNED = 32
LIMIT_MESSAGE = 1024
LIMIT_RULE_NAME = 255
LIMIT_RULE_SHORT = 1024
LIMIT_RULE_FULL = 2048

# Canonical target-config signedness strings (not JSON booleans).
TIME_T_SIGNEDNESS = frozenset({"signed", "unsigned"})

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CREDENTIAL_NEEDLES = (
    "authorization:",
    "api_key=",
    "apikey=",
    "secret=",
    "password=",
    "access_token=",
    "bearer ",
)
_URL_WITH_USERINFO_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/\s]*@")

QUALIFICATION_REVIEW = (
    "Findings are candidates for human review, not confirmed defects."
)


def fail(category: str, *, index: int | None = None, field: str | None = None) -> None:
    """Raise a controlled export error without interpolating untrusted values."""
    parts = [category]
    if index is not None:
        parts.append(f"index={index}")
    if field is not None:
        parts.append(f"field={field}")
    raise SarifExportError("; ".join(parts))


def is_exact_json_int(value: Any) -> bool:
    """True when ``value`` is a JSON integer (Python ``int``, not bool/float)."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_exact_json_number(value: Any) -> bool:
    """True for JSON numbers that are int or finite float (not bool)."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def require_exact_int(
    value: Any,
    *,
    category: str,
    index: int | None = None,
    field: str | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if not is_exact_json_int(value):
        fail(category, index=index, field=field)
    if minimum is not None and value < minimum:
        fail(category, index=index, field=field)
    if maximum is not None and value > maximum:
        fail(category, index=index, field=field)
    return value


def require_confidence(
    value: Any,
    *,
    category: str,
    index: int | None = None,
    field: str = "confidence",
) -> float:
    """Accept finite JSON numbers in ``[0.0, 1.0]``; reject str/bool/non-finite."""
    if isinstance(value, (bool, str)):
        fail(category, index=index, field=field)
    if not is_exact_json_number(value):
        fail(category, index=index, field=field)
    number = float(value)
    if not (0.0 <= number <= 1.0):
        fail(category, index=index, field=field)
    return number


def _looks_like_absolute_local_path(value: str) -> bool:
    if value.startswith(("/", "\\", "\\\\", "//")):
        return True
    return bool(len(value) >= 3 and value[1] == ":" and value[2] in "\\/")


def _reject_credential_like(
    value: str,
    *,
    category: str,
    index: int | None = None,
    field: str | None = None,
    reject_absolute_paths: bool = True,
) -> None:
    lowered = value.lower()
    for needle in _CREDENTIAL_NEEDLES:
        if needle in lowered:
            fail(category, index=index, field=field)
    if _URL_WITH_USERINFO_RE.match(value):
        fail(category, index=index, field=field)
    if reject_absolute_paths and _looks_like_absolute_local_path(value):
        fail(category, index=index, field=field)


def require_nonempty_str(
    value: Any,
    *,
    category: str,
    index: int | None = None,
    field: str | None = None,
    limit: int,
    reject_absolute_paths: bool = True,
) -> str:
    if not isinstance(value, str) or value.strip() == "":
        fail(category, index=index, field=field)
    if _CONTROL_RE.search(value):
        fail(category, index=index, field=field)
    if len(value) > limit:
        fail(category, index=index, field=field)
    _reject_credential_like(
        value,
        category=category,
        index=index,
        field=field,
        reject_absolute_paths=reject_absolute_paths,
    )
    return value


def require_optional_str(
    value: Any,
    *,
    category: str,
    index: int | None = None,
    field: str | None = None,
    limit: int,
) -> str | None:
    if value is None:
        return None
    return require_nonempty_str(
        value, category=category, index=index, field=field, limit=limit
    )


def bound_result_message(
    *,
    descriptive: str,
    assessment_text: str,
    qualification: str = QUALIFICATION_REVIEW,
    limit: int = LIMIT_MESSAGE,
) -> str:
    """Bound a result message while preserving assessment status and qualification.

    Truncates only the descriptive prefix when needed. Never drops
    ``assessment_text`` or the required qualification sentence.
    """
    if not isinstance(descriptive, str) or not isinstance(assessment_text, str):
        fail("message_type")
    if not isinstance(qualification, str) or not qualification.strip():
        fail("message_qualification")
    descriptive = _CONTROL_RE.sub("", descriptive)
    assessment_text = _CONTROL_RE.sub("", assessment_text)
    # Ensure assessment_text ends with punctuation spacing for joining.
    assessment = assessment_text.rstrip()
    if assessment and assessment[-1] not in ".!?":
        assessment = assessment + "."
    reserved = f" {assessment} {qualification}"
    if len(reserved) >= limit:
        # Extreme case: keep qualification + as much assessment as fits.
        if len(qualification) + 1 >= limit:
            return qualification[:limit]
        room = limit - len(qualification) - 1
        return f"{assessment[: max(0, room - 1)].rstrip()} {qualification}"
    room = limit - len(reserved)
    desc = descriptive.rstrip()
    if len(desc) > room:
        if room <= 3:
            desc = ""
        else:
            desc = desc[: room - 3].rstrip() + "..."
    if desc:
        return f"{desc}{reserved}"
    return reserved.lstrip()


def bound_message(text: str, *, limit: int = LIMIT_MESSAGE) -> str:
    """Bound a generic human-readable string (non-result). Prefer bound_result_message."""
    if not isinstance(text, str):
        fail("message_type")
    if _CONTROL_RE.search(text):
        text = _CONTROL_RE.sub("", text)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def require_scalar_env_value(
    value: Any,
    *,
    expected: type | tuple[type, ...],
    field: str,
    limit: int | None = None,
) -> Any:
    """Validate allowlisted target-config scalars without full env-schema validation.

    Supported exported scalars:
    - ``config_id`` / ``hardware_model``: non-empty strings within documented limits
    - ``time_t_size_bits``: exact JSON integer
    - ``time_t_signed``: canonical string ``signed`` or ``unsigned`` (not bool)
    """
    if isinstance(value, bool) and expected is not bool and bool not in (
        expected if isinstance(expected, tuple) else (expected,)
    ):
        fail("target_config_type", field=field)
    if expected is int:
        if not is_exact_json_int(value):
            fail("target_config_type", field=field)
        return value
    if expected is bool:
        if not isinstance(value, bool):
            fail("target_config_type", field=field)
        return value
    if expected is str:
        if not isinstance(value, str) or value.strip() == "":
            fail("target_config_type", field=field)
        if _CONTROL_RE.search(value):
            fail("target_config_type", field=field)
        max_len = limit if limit is not None else LIMIT_CONFIG_ID
        if len(value) > max_len:
            fail("target_config_length", field=field)
        _reject_credential_like(value, category="target_config_type", field=field)
        if field == "time_t_signed" and value not in TIME_T_SIGNEDNESS:
            fail("target_config_signedness", field=field)
        return value
    fail("target_config_type", field=field)


def safe_relative_rules_identity(rules_path: Any) -> str | None:
    """Return a safe relative rules-catalog identity, or None to omit."""
    if not isinstance(rules_path, str) or not rules_path.strip():
        return None
    if _CONTROL_RE.search(rules_path):
        return None
    if _looks_like_absolute_local_path(rules_path):
        return None
    if "://" in rules_path:
        return None
    if ".." in rules_path.replace("\\", "/").split("/"):
        return None
    if len(rules_path) > 200:
        return None
    try:
        _reject_credential_like(
            rules_path, category="rules_path", reject_absolute_paths=False
        )
    except SarifExportError:
        return None
    return rules_path.replace("\\", "/")
