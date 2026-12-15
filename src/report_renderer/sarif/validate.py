# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Offline OASIS SARIF 2.1.0 schema and structural TACS subset validation.

This module does not replace the official OASIS schema. It enforces the intended
TACS-generated subset as defense in depth after conversion and encoding.
"""

from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from jsonschema import Draft4Validator

from report_renderer.sarif.errors import SarifExportError
from report_renderer.sarif.fingerprint import FINGERPRINT_PROPERTY, FINGERPRINT_VERSION
from report_renderer.sarif.safety import QUALIFICATION_REVIEW
from report_renderer.sarif.uri import normalize_relative_path

COLUMN_KIND = "unicodeCodePoints"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

_REQUIRED_RESULT_PROPERTY_KEYS = frozenset(
    {
        "tacsCandidateId",
        "tacsDiscoveryMethod",
        "tacsRisk",
        "tacsSymbol",
        "tacsAnalysisCoverage",
        "tacsAssessmentAvailability",
        "tacsAssessments",
    }
)

_ALLOWED_RESULT_PROPERTY_KEYS = _REQUIRED_RESULT_PROPERTY_KEYS | frozenset(
    {
        "tacsFunctionId",
        "tacsCatalogRuleId",
    }
)

_ALLOWED_ASSESSMENT_PROPERTY_KEYS = frozenset(
    {
        "assessmentId",
        "executionStatus",
        "verdict",
        "confidence",
        "analysisMode",
        "functionId",
    }
)

_REQUIRED_RUN_PROPERTY_KEYS = frozenset(
    {
        "tacsReportSchemaVersion",
        "tacsRendererPackageVersion",
        "tacsAnalysisStatus",
        "tacsQualifications",
    }
)

_ALLOWED_RUN_PROPERTY_KEYS = _REQUIRED_RUN_PROPERTY_KEYS | frozenset(
    {
        "tacsLlmProvider",
        "tacsModel",
        "tacsReasoningEffort",
        "tacsTargetConfigId",
        "tacsHardwareModel",
        "tacsTimeTSizeBits",
        "tacsTimeTSigned",
        "tacsRulesPath",
    }
)

_PROHIBITED_STRUCTURE_KEYS = frozenset(
    {
        "snippet",
        "snippets",
        "rendered",
        "contents",
        "one_line_snippet",
        "source_snippet",
        "raw_prompt",
        "provider_response",
        "prompt",
        "full_function_body",
        "function_body",
    }
)

_EXECUTION_STATUSES = frozenset({"completed", "analysis_error", "not_requested"})
_VERDICTS = frozenset({"yes", "no", "abstain"})
_COVERAGE = frozenset({"grouped", "ungrouped"})
_AVAILABILITY = frozenset(
    {"not_requested", "missing", "associated", "analysis_error", "mixed"}
)
_ANALYSIS_STATUSES = frozenset({"complete", "partial", "failed", "not_requested"})
_SIGNEDNESS = frozenset({"signed", "unsigned"})

_ALLOWED_ROOT_KEYS = frozenset({"$schema", "version", "runs"})
_ALLOWED_RUN_KEYS = frozenset(
    {"tool", "columnKind", "conversion", "results", "properties"}
)
_ALLOWED_RESULT_KEYS = frozenset(
    {
        "ruleId",
        "ruleIndex",
        "level",
        "message",
        "locations",
        "partialFingerprints",
        "properties",
    }
)
_ALLOWED_PHYSICAL_KEYS = frozenset({"artifactLocation", "region"})
_ALLOWED_ARTIFACT_KEYS = frozenset({"uri"})
_ALLOWED_REGION_KEYS = frozenset(
    {"startLine", "endLine", "startColumn", "endColumn"}
)


@lru_cache(maxsize=1)
def load_sarif_schema() -> dict[str, Any]:
    """Load the vendored OASIS SARIF 2.1.0 schema from package data."""
    package = resources.files("report_renderer.sarif.schema")
    schema_path = package.joinpath("sarif-schema-2.1.0.json")
    with schema_path.open("r", encoding="utf-8") as handle:
        schema = json.load(handle)
    if not isinstance(schema, dict):
        raise SarifExportError("vendored_schema_invalid")
    return schema


def validate_against_sarif_schema(document: dict[str, Any]) -> None:
    """Validate ``document`` against the official SARIF 2.1.0 JSON Schema."""
    schema = load_sarif_schema()
    validator = Draft4Validator(schema)
    errors = sorted(validator.iter_errors(document), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        path = "/".join(str(p) for p in first.path) or "$"
        # Do not interpolate untrusted schema messages that may echo input.
        raise SarifExportError(f"sarif_schema_validation:{path}")


def _reject_prohibited_keys(obj: Any, *, depth: int = 0) -> None:
    """Walk structures and reject prohibited nested keys (not string values).

    Diagnostics use depth/index only — never untrusted key names or values.
    """
    if depth > 64:
        raise SarifExportError("structure_depth")
    if isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                raise SarifExportError("non_string_property_key")
            if key in _PROHIBITED_STRUCTURE_KEYS:
                raise SarifExportError("prohibited_structure")
            _reject_prohibited_keys(value, depth=depth + 1)
    elif isinstance(obj, list):
        for value in obj:
            _reject_prohibited_keys(value, depth=depth + 1)


def _validate_artifact_uri(uri: Any, *, index: int) -> None:
    """Independently validate artifact URIs with converter path-safety policy."""
    if not isinstance(uri, str) or not uri:
        raise SarifExportError(f"artifact_uri:index={index}")
    if uri.startswith("/") or "\\" in uri or "://" in uri:
        raise SarifExportError(f"artifact_uri_unsafe:index={index}")
    try:
        decoded_segments = []
        for segment in uri.split("/"):
            if segment == "":
                raise SarifExportError(f"artifact_uri_segment:index={index}")
            decoded = unquote(segment, errors="strict")
            decoded_segments.append(decoded)
        decoded_path = "/".join(decoded_segments)
        normalize_relative_path(decoded_path, field="artifact_uri")
    except SarifExportError:
        raise SarifExportError(f"artifact_uri_policy:index={index}") from None
    except (ValueError, UnicodeError):
        raise SarifExportError(f"artifact_uri_decode:index={index}") from None


def _validate_assessment_entry(entry: Any, *, result_index: int, assess_index: int) -> str:
    if not isinstance(entry, dict):
        raise SarifExportError(
            f"assessment_entry_type:result={result_index}:index={assess_index}"
        )
    extra = set(entry) - _ALLOWED_ASSESSMENT_PROPERTY_KEYS
    if extra:
        raise SarifExportError(
            f"assessment_unexpected_keys:result={result_index}:index={assess_index}"
        )
    for required in ("assessmentId", "executionStatus"):
        if required not in entry:
            raise SarifExportError(
                f"assessment_missing_field:result={result_index}:index={assess_index}"
            )
    assessment_id = entry["assessmentId"]
    if not isinstance(assessment_id, str) or not assessment_id.strip():
        raise SarifExportError(
            f"assessment_id:result={result_index}:index={assess_index}"
        )
    status = entry["executionStatus"]
    if not isinstance(status, str) or status not in _EXECUTION_STATUSES:
        raise SarifExportError(
            f"assessment_status:result={result_index}:index={assess_index}"
        )
    verdict = entry.get("verdict")
    if status == "completed":
        if verdict is None or not isinstance(verdict, str) or verdict not in _VERDICTS:
            raise SarifExportError(
                f"assessment_verdict:result={result_index}:index={assess_index}"
            )
    elif verdict is not None:
        raise SarifExportError(
            f"assessment_verdict_status:result={result_index}:index={assess_index}"
        )
    if "confidence" in entry:
        conf = entry["confidence"]
        if isinstance(conf, bool) or not isinstance(conf, (int, float)):
            raise SarifExportError(
                f"assessment_confidence:result={result_index}:index={assess_index}"
            )
        if isinstance(conf, float) and not math.isfinite(conf):
            raise SarifExportError(
                f"assessment_confidence:result={result_index}:index={assess_index}"
            )
        if not (0.0 <= float(conf) <= 1.0):
            raise SarifExportError(
                f"assessment_confidence_range:result={result_index}:index={assess_index}"
            )
    for key in ("analysisMode", "functionId"):
        if key in entry and (not isinstance(entry[key], str) or not entry[key].strip()):
            raise SarifExportError(
                f"assessment_field_type:result={result_index}:index={assess_index}"
            )
    return assessment_id


def _validate_result_properties(props: Any, *, index: int) -> str:
    if not isinstance(props, dict):
        raise SarifExportError(f"result_properties_type:index={index}")
    missing = _REQUIRED_RESULT_PROPERTY_KEYS - set(props)
    if missing:
        raise SarifExportError(f"result_missing_properties:index={index}")
    extra = set(props) - _ALLOWED_RESULT_PROPERTY_KEYS
    if extra:
        raise SarifExportError(f"result_unexpected_properties:index={index}")

    cid = props["tacsCandidateId"]
    if not isinstance(cid, str) or not cid.strip():
        raise SarifExportError(f"candidate_id_missing:index={index}")

    for key in (
        "tacsDiscoveryMethod",
        "tacsRisk",
        "tacsSymbol",
        "tacsAssessmentAvailability",
    ):
        if not isinstance(props[key], str) or not props[key].strip():
            raise SarifExportError(f"result_property_type:index={index}")
    if props["tacsAnalysisCoverage"] not in _COVERAGE:
        raise SarifExportError(f"analysis_coverage:index={index}")
    if props["tacsAssessmentAvailability"] not in _AVAILABILITY:
        raise SarifExportError(f"assessment_availability:index={index}")

    assessments = props["tacsAssessments"]
    if not isinstance(assessments, list):
        raise SarifExportError(f"tacsAssessments_type:index={index}")
    seen_aids: set[str] = set()
    for assess_index, entry in enumerate(assessments):
        aid = _validate_assessment_entry(
            entry, result_index=index, assess_index=assess_index
        )
        if aid in seen_aids:
            raise SarifExportError(
                f"duplicate_assessment_id:result={index}:index={assess_index}"
            )
        seen_aids.add(aid)

    for key in ("tacsFunctionId", "tacsCatalogRuleId"):
        if key in props and (not isinstance(props[key], str) or not props[key].strip()):
            raise SarifExportError(f"result_property_type:index={index}")
    return cid


def _validate_run_properties(props: Any) -> None:
    if not isinstance(props, dict):
        raise SarifExportError("run_properties_type")
    missing = _REQUIRED_RUN_PROPERTY_KEYS - set(props)
    if missing:
        raise SarifExportError("run_missing_properties")
    extra = set(props) - _ALLOWED_RUN_PROPERTY_KEYS
    if extra:
        raise SarifExportError("run_unexpected_properties")

    quals = props["tacsQualifications"]
    if not isinstance(quals, list) or len(quals) != 2:
        raise SarifExportError("qualifications_count")
    if not all(isinstance(v, str) and v.strip() for v in quals):
        raise SarifExportError("qualifications_type")
    if QUALIFICATION_REVIEW not in quals:
        raise SarifExportError("qualifications_review_missing")
    if props["tacsAnalysisStatus"] not in _ANALYSIS_STATUSES:
        raise SarifExportError("analysis_status")
    if not isinstance(props["tacsReportSchemaVersion"], str):
        raise SarifExportError("report_schema_version_type")
    if not isinstance(props["tacsRendererPackageVersion"], str):
        raise SarifExportError("renderer_version_type")

    for key, value in props.items():
        if key in _REQUIRED_RUN_PROPERTY_KEYS:
            continue
        if key == "tacsTimeTSizeBits":
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise SarifExportError("time_t_size_bits_type")
            continue
        if key == "tacsTimeTSigned":
            if not isinstance(value, str) or value not in _SIGNEDNESS:
                raise SarifExportError("time_t_signed_type")
            continue
        if not isinstance(value, str) or not value.strip():
            raise SarifExportError("run_property_type")


def _validate_rule_descriptor(rule: Any, *, index: int) -> None:
    if not isinstance(rule, dict):
        raise SarifExportError(f"rule_type:index={index}")
    if not isinstance(rule.get("id"), str) or not rule["id"].strip():
        raise SarifExportError(f"rule_id:index={index}")
    # Reject unexpected nested source-bearing bags on rules.
    props = rule.get("properties")
    if props is not None and not isinstance(props, dict):
        raise SarifExportError(f"rule_properties:index={index}")
    if isinstance(props, dict):
        for key in props:
            if key in _PROHIBITED_STRUCTURE_KEYS:
                raise SarifExportError(f"rule_prohibited:index={index}")


def validate_sarif_semantics(
    document: dict[str, Any],
    *,
    expected_result_count: int,
    expected_candidate_ids: set[str] | None = None,
) -> None:
    """Enforce TACS-specific semantic and structural constraints."""
    extra_root = set(document) - _ALLOWED_ROOT_KEYS
    if extra_root:
        raise SarifExportError("root_unexpected_keys")
    if document.get("version") != "2.1.0":
        raise SarifExportError("sarif_version")
    runs = document.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        raise SarifExportError("run_count")
    run = runs[0]
    if not isinstance(run, dict):
        raise SarifExportError("run_type")
    extra_run = set(run) - _ALLOWED_RUN_KEYS
    if extra_run:
        raise SarifExportError("run_unexpected_keys")
    if run.get("columnKind") != COLUMN_KIND:
        raise SarifExportError("column_kind")

    _reject_prohibited_keys(document)

    tool = run.get("tool")
    if not isinstance(tool, dict) or not isinstance(tool.get("driver"), dict):
        raise SarifExportError("tool_driver")
    driver = tool["driver"]
    if driver.get("name") != "TACS":
        raise SarifExportError("tool_name")
    rules = driver.get("rules")
    if not isinstance(rules, list):
        raise SarifExportError("rules_type")
    rule_ids = []
    for rule_index, rule in enumerate(rules):
        _validate_rule_descriptor(rule, index=rule_index)
        rule_ids.append(rule["id"])
    if len(rule_ids) != len(set(rule_ids)):
        raise SarifExportError("duplicate_rule_ids")
    rule_id_set = set(rule_ids)

    conversion = run.get("conversion")
    if not isinstance(conversion, dict):
        raise SarifExportError("conversion_type")
    conv_tool = ((conversion.get("tool") or {}).get("driver")) or {}
    if not isinstance(conv_tool, dict) or not isinstance(conv_tool.get("name"), str):
        raise SarifExportError("conversion_tool")

    results = run.get("results")
    if not isinstance(results, list):
        raise SarifExportError("results_type")
    if len(results) != expected_result_count:
        raise SarifExportError("result_count")

    seen_candidate_ids: set[str] = set()
    for index, result in enumerate(results):
        if not isinstance(result, dict):
            raise SarifExportError(f"result_type:index={index}")
        extra_result = set(result) - _ALLOWED_RESULT_KEYS
        if extra_result:
            raise SarifExportError(f"result_unexpected_keys:index={index}")
        if "kind" in result:
            raise SarifExportError(f"result_kind_present:index={index}")
        if result.get("level") != "note":
            raise SarifExportError(f"result_level:index={index}")

        message = result.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("text"), str):
            raise SarifExportError(f"result_message:index={index}")
        if QUALIFICATION_REVIEW not in message["text"]:
            raise SarifExportError(f"result_message_qualification:index={index}")

        rule_id = result.get("ruleId")
        if rule_id not in rule_id_set:
            raise SarifExportError(f"rule_id_unknown:index={index}")
        rule_index = result.get("ruleIndex")
        if not isinstance(rule_index, int) or isinstance(rule_index, bool):
            raise SarifExportError(f"rule_index_type:index={index}")
        if rule_index < 0 or rule_index >= len(rules):
            raise SarifExportError(f"rule_index_range:index={index}")
        if rules[rule_index].get("id") != rule_id:
            raise SarifExportError(f"rule_index_mismatch:index={index}")

        locations = result.get("locations")
        if not isinstance(locations, list) or len(locations) != 1:
            raise SarifExportError(f"locations_count:index={index}")
        loc0 = locations[0]
        if not isinstance(loc0, dict) or set(loc0) - {"physicalLocation"}:
            raise SarifExportError(f"location_type:index={index}")
        phys = loc0.get("physicalLocation")
        if not isinstance(phys, dict):
            raise SarifExportError(f"physical_location:index={index}")
        if set(phys) - _ALLOWED_PHYSICAL_KEYS:
            raise SarifExportError(f"unsupported_location_fields:index={index}")
        artifact = phys.get("artifactLocation")
        if not isinstance(artifact, dict) or set(artifact) - _ALLOWED_ARTIFACT_KEYS:
            raise SarifExportError(f"artifact_location:index={index}")
        _validate_artifact_uri(artifact.get("uri"), index=index)

        region = phys.get("region")
        if not isinstance(region, dict):
            raise SarifExportError(f"region:index={index}")
        if set(region) - _ALLOWED_REGION_KEYS:
            raise SarifExportError(f"region_unexpected:index={index}")
        start_line = region.get("startLine")
        if not isinstance(start_line, int) or isinstance(start_line, bool) or start_line < 1:
            raise SarifExportError(f"start_line:index={index}")
        for col_key in ("startColumn", "endColumn"):
            if col_key in region:
                col = region[col_key]
                if not isinstance(col, int) or isinstance(col, bool) or col < 1:
                    raise SarifExportError(f"{col_key}:index={index}")
        if (
            "startColumn" in region
            and "endColumn" in region
            and region["endColumn"] <= region["startColumn"]
        ):
            raise SarifExportError(f"column_range:index={index}")
        for key, value in region.items():
            if key in _ALLOWED_REGION_KEYS and (
                not isinstance(value, int) or isinstance(value, bool)
            ):
                raise SarifExportError(f"region_int:index={index}")

        fingerprints = result.get("partialFingerprints")
        if not isinstance(fingerprints, dict):
            raise SarifExportError(f"fingerprints_type:index={index}")
        if set(fingerprints) != {FINGERPRINT_PROPERTY}:
            raise SarifExportError(f"fingerprint_unexpected:index={index}")
        fp = fingerprints[FINGERPRINT_PROPERTY]
        if not isinstance(fp, str) or not _HEX64_RE.match(fp):
            raise SarifExportError(f"fingerprint_format:index={index}")
        if FINGERPRINT_VERSION != FINGERPRINT_PROPERTY:
            raise SarifExportError("fingerprint_version_mismatch")

        cid = _validate_result_properties(result.get("properties"), index=index)
        if cid in seen_candidate_ids:
            raise SarifExportError(f"duplicate_exported_candidate:index={index}")
        seen_candidate_ids.add(cid)

    if expected_candidate_ids is not None:
        if seen_candidate_ids != expected_candidate_ids:
            raise SarifExportError("candidate_identity_coverage")
    elif expected_result_count == 0 and seen_candidate_ids:
        raise SarifExportError("candidate_identity_coverage")

    run_props = run.get("properties")
    if run_props is None:
        raise SarifExportError("run_properties_missing")
    _validate_run_properties(run_props)


def encode_sarif_document(document: dict[str, Any]) -> str:
    """Encode SARIF JSON text with non-finite rejection."""
    try:
        return json.dumps(document, indent=2, allow_nan=False, ensure_ascii=False)
    except (TypeError, ValueError):
        raise SarifExportError("sarif_encode") from None


def validate_encoded_sarif(
    text: str,
    *,
    expected_result_count: int,
    expected_candidate_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Parse encoded text and validate schema plus semantics on that exact document."""
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        raise SarifExportError("encoded_sarif_json") from None
    if not isinstance(document, dict):
        raise SarifExportError("encoded_sarif_root")
    validate_against_sarif_schema(document)
    validate_sarif_semantics(
        document,
        expected_result_count=expected_result_count,
        expected_candidate_ids=expected_candidate_ids,
    )
    return document


def schema_file_path() -> Path:
    """Filesystem path of the vendored schema when available (tests/diagnostics)."""
    return Path(
        str(
            resources.files("report_renderer.sarif.schema").joinpath(
                "sarif-schema-2.1.0.json"
            )
        )
    )
