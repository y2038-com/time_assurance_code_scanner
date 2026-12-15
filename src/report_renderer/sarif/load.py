# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Strict loading of canonical schema 1.3 reports for SARIF export.

Exact raw JSON types are validated before pydantic model validation so that
coercion and defaults cannot normalize malformed evidence.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from report_renderer.sarif.errors import SarifExportError
from report_renderer.sarif.safety import (
    LIMIT_ARTIFACT_URI,
    LIMIT_ASSESSMENT_ID,
    LIMIT_CANDIDATE_ID,
    LIMIT_DISCOVERY_METHOD,
    LIMIT_FUNCTION_ID,
    LIMIT_RISK,
    LIMIT_RULE_ID,
    LIMIT_SYMBOL,
    fail,
    is_exact_json_int,
    require_confidence,
    require_exact_int,
    require_nonempty_str,
)
from report_renderer.sarif.uri import normalize_relative_path
from tacs.core.schema import (
    DISCOVERY_METHODS,
    PUBLIC_RESULT_SCHEMA_VERSION,
    AssessmentExecutionStatus,
    CandidateEvidence,
    RunAnalysisStatus,
    ScanResults,
)

_REQUIRED_TOP_LEVEL = (
    "schema_version",
    "meta",
    "candidates",
    "assessments",
    "findings",
)

# Observed catalog risks are high/medium; low is also a legitimate catalog
# severity. Canonical schema 1.3 types ``risk`` as a free string; SARIF export
# constrains to this documented domain rather than inventing additional labels.
SUPPORTED_RISKS = frozenset({"high", "medium", "low"})

_REQUIRED_CANDIDATE_KEYS = (
    "candidate_id",
    "file",
    "line",
    "symbol",
    "risk",
    "one_line_snippet",
    "discovery_method",
    "analysis_coverage",
)

_REQUIRED_ASSESSMENT_KEYS = (
    "assessment_id",
    "function_id",
    "candidate_ids",
    "execution_status",
)

_ANALYSIS_STATUSES = frozenset({"complete", "partial", "failed", "not_requested"})
_EXECUTION_STATUSES = frozenset({"completed", "analysis_error", "not_requested"})
_VERDICTS = frozenset({"yes", "no", "abstain"})
_COVERAGE = frozenset({"grouped", "ungrouped"})


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            fail("duplicate_json_key")
        out[key] = value
    return out


def _reject_nonfinite_constant(token: str) -> Any:
    fail("nonfinite_json_constant")


def _assert_finite(value: Any) -> None:
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        fail("nonfinite_number")
    if isinstance(value, dict):
        for child in value.values():
            _assert_finite(child)
    elif isinstance(value, list):
        for child in value:
            _assert_finite(child)


def load_raw_json_object(path: Path) -> dict[str, Any]:
    """Decode a JSON object with duplicate-key and non-finite rejection."""
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise SarifExportError(f"cannot_read_report:{type(exc).__name__}") from None
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise SarifExportError("invalid_utf8") from None
    try:
        raw = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite_constant,
        )
    except SarifExportError:
        raise
    except json.JSONDecodeError:
        raise SarifExportError("malformed_json") from None
    except ValueError:
        raise SarifExportError("invalid_json_value") from None
    if not isinstance(raw, dict):
        fail("root_not_object")
    _assert_finite(raw)
    return raw


def _require_list(raw: dict[str, Any], key: str) -> list[Any]:
    value = raw.get(key)
    if not isinstance(value, list):
        fail("top_level_array_type", field=key)
    return value


def _validate_schema_version(raw: dict[str, Any]) -> None:
    version = raw.get("schema_version")
    if not isinstance(version, str):
        fail("schema_version_type")
    if version != PUBLIC_RESULT_SCHEMA_VERSION:
        fail("unsupported_schema_version")


def _raw_validate_candidate(raw: dict[str, Any], *, index: int) -> None:
    for key in _REQUIRED_CANDIDATE_KEYS:
        if key not in raw:
            fail("candidate_missing_field", index=index, field=key)

    require_nonempty_str(
        raw["candidate_id"],
        category="candidate_id",
        index=index,
        field="candidate_id",
        limit=LIMIT_CANDIDATE_ID,
    )
    file_path = require_nonempty_str(
        raw["file"],
        category="candidate_file",
        index=index,
        field="file",
        limit=LIMIT_ARTIFACT_URI,
    )
    # Path safety (relative, no traversal). Diagnostic uses fixed field name.
    try:
        normalize_relative_path(file_path, field="candidate_file")
    except SarifExportError:
        fail("candidate_file_unsafe", index=index, field="file")

    require_exact_int(raw["line"], category="candidate_line", index=index, field="line", minimum=1)

    for col_field in ("col_start", "col_end"):
        if col_field not in raw or raw[col_field] is None:
            continue
        require_exact_int(
            raw[col_field],
            category="candidate_column",
            index=index,
            field=col_field,
            minimum=0,
        )
    if (
        raw.get("col_start") is not None
        and raw.get("col_end") is not None
        and is_exact_json_int(raw["col_start"])
        and is_exact_json_int(raw["col_end"])
        and raw["col_end"] < raw["col_start"]
    ):
        fail("candidate_column_range", index=index, field="col_end")

    require_nonempty_str(
        raw["symbol"],
        category="candidate_symbol",
        index=index,
        field="symbol",
        limit=LIMIT_SYMBOL,
    )
    risk = require_nonempty_str(
        raw["risk"],
        category="candidate_risk",
        index=index,
        field="risk",
        limit=LIMIT_RISK,
    )
    if risk not in SUPPORTED_RISKS:
        fail("candidate_risk_domain", index=index, field="risk")

    method = require_nonempty_str(
        raw["discovery_method"],
        category="discovery_method",
        index=index,
        field="discovery_method",
        limit=LIMIT_DISCOVERY_METHOD,
    )
    if method not in DISCOVERY_METHODS:
        fail("discovery_method_unsupported", index=index, field="discovery_method")

    coverage = raw["analysis_coverage"]
    if not isinstance(coverage, str) or coverage not in _COVERAGE:
        fail("analysis_coverage", index=index, field="analysis_coverage")

    if "rule_id" in raw and raw["rule_id"] is not None:
        require_nonempty_str(
            raw["rule_id"],
            category="rule_id",
            index=index,
            field="rule_id",
            limit=LIMIT_RULE_ID,
        )

    function_id = raw.get("function_id")
    if coverage == "grouped":
        require_nonempty_str(
            function_id,
            category="function_id",
            index=index,
            field="function_id",
            limit=LIMIT_FUNCTION_ID,
        )
    elif function_id is not None:
        fail("ungrouped_function_id", index=index, field="function_id")

    # one_line_snippet is required by schema but must never enter SARIF.
    if not isinstance(raw["one_line_snippet"], str):
        fail("snippet_type", index=index, field="one_line_snippet")


def _raw_validate_assessment(raw: dict[str, Any], *, index: int) -> None:
    for key in _REQUIRED_ASSESSMENT_KEYS:
        if key not in raw:
            fail("assessment_missing_field", index=index, field=key)

    require_nonempty_str(
        raw["assessment_id"],
        category="assessment_id",
        index=index,
        field="assessment_id",
        limit=LIMIT_ASSESSMENT_ID,
    )
    require_nonempty_str(
        raw["function_id"],
        category="assessment_function_id",
        index=index,
        field="function_id",
        limit=LIMIT_FUNCTION_ID,
    )

    status = raw["execution_status"]
    if not isinstance(status, str) or status not in _EXECUTION_STATUSES:
        fail("execution_status", index=index, field="execution_status")

    refs = raw["candidate_ids"]
    if not isinstance(refs, list):
        fail("candidate_ids_type", index=index, field="candidate_ids")
    seen_refs: set[str] = set()
    for ref_index, cid in enumerate(refs):
        if not isinstance(cid, str) or not cid.strip():
            fail("candidate_ref_type", index=index, field="candidate_ids")
        if cid in seen_refs:
            fail("duplicate_candidate_ref", index=index, field="candidate_ids")
        seen_refs.add(cid)
        if len(cid) > LIMIT_CANDIDATE_ID:
            fail("candidate_ref_length", index=index, field="candidate_ids")

    verdict = raw.get("verdict", None)
    if status == "completed":
        if verdict is None:
            fail("completed_without_verdict", index=index, field="verdict")
        if not isinstance(verdict, str) or verdict not in _VERDICTS:
            fail("verdict", index=index, field="verdict")
    else:
        if verdict is not None:
            fail("verdict_with_unsuccessful_status", index=index, field="verdict")

    if "confidence" in raw and raw["confidence"] is not None:
        require_confidence(
            raw["confidence"],
            category="assessment_confidence",
            index=index,
            field="confidence",
        )

    if "analysis_mode" in raw and raw["analysis_mode"] is not None:
        require_nonempty_str(
            raw["analysis_mode"],
            category="analysis_mode",
            index=index,
            field="analysis_mode",
            limit=64,
        )


def _raw_validate_summary_counts(
    summary: Any,
    *,
    fields: tuple[str, ...],
    category: str,
) -> dict[str, int]:
    if not isinstance(summary, dict):
        fail(category, field="summary")
    out: dict[str, int] = {}
    for field in fields:
        if field not in summary:
            fail(category, field=field)
        out[field] = require_exact_int(
            summary[field], category=category, field=field, minimum=0
        )
    return out


def _raw_validate_meta(meta: Any, *, n_candidates: int, n_assessments: int, n_findings: int) -> None:
    if not isinstance(meta, dict):
        fail("meta_type")

    for required in (
        "root",
        "rules_path",
        "model",
        "confidence_floor",
        "metrics",
        "timestamp",
        "candidate_summary",
        "analysis_status",
        "assessment_summary",
    ):
        if required not in meta:
            fail("meta_missing_field", field=required)

    status = meta["analysis_status"]
    if not isinstance(status, str) or status not in _ANALYSIS_STATUSES:
        fail("analysis_status", field="analysis_status")

    cand_sum = _raw_validate_summary_counts(
        meta["candidate_summary"],
        fields=(
            "total",
            "grouped",
            "ungrouped",
            "functions_with_candidates",
            "findings",
        ),
        category="candidate_summary",
    )
    assess_sum = _raw_validate_summary_counts(
        meta["assessment_summary"],
        fields=(
            "total",
            "completed",
            "yes",
            "no",
            "abstain",
            "analysis_errors",
            "not_requested",
            "findings",
        ),
        category="assessment_summary",
    )

    if cand_sum["total"] != n_candidates:
        fail("candidate_summary_total")
    if assess_sum["total"] != n_assessments:
        fail("assessment_summary_total")
    if cand_sum["findings"] != n_findings:
        fail("candidate_summary_findings")
    if assess_sum["findings"] != n_findings:
        fail("assessment_summary_findings")

    # confidence_floor: JSON number (int or float), finite; schema allows float.
    floor = meta["confidence_floor"]
    if isinstance(floor, (bool, str)):
        fail("confidence_floor_type", field="confidence_floor")
    if not (isinstance(floor, (int, float))):
        fail("confidence_floor_type", field="confidence_floor")
    if isinstance(floor, float) and not math.isfinite(floor):
        fail("confidence_floor_type", field="confidence_floor")

    if (
        "llm_provider" in meta
        and meta["llm_provider"] is not None
        and not isinstance(meta["llm_provider"], str)
    ):
        fail("llm_provider_type", field="llm_provider")
    if "model" in meta and not isinstance(meta["model"], str):
        fail("model_type", field="model")
    if (
        "reasoning_effort" in meta
        and meta["reasoning_effort"] is not None
        and not isinstance(meta["reasoning_effort"], str)
    ):
        fail("reasoning_effort_type", field="reasoning_effort")


def validate_raw_evidence(raw: dict[str, Any]) -> None:
    """Exact raw-type and structural checks before pydantic validation."""
    for key in _REQUIRED_TOP_LEVEL:
        if key not in raw:
            fail("missing_top_level", field=key)
    _validate_schema_version(raw)

    candidates = _require_list(raw, "candidates")
    assessments = _require_list(raw, "assessments")
    findings = _require_list(raw, "findings")
    for index, item in enumerate(candidates):
        if not isinstance(item, dict):
            fail("candidate_not_object", index=index)
    for index, item in enumerate(assessments):
        if not isinstance(item, dict):
            fail("assessment_not_object", index=index)
    for index, item in enumerate(findings):
        if not isinstance(item, dict):
            fail("finding_not_object", index=index)

    _raw_validate_meta(
        raw["meta"],
        n_candidates=len(candidates),
        n_assessments=len(assessments),
        n_findings=len(findings),
    )

    seen_candidate_ids: set[str] = set()
    grouped = ungrouped = 0
    functions: set[str] = set()
    for index, candidate in enumerate(candidates):
        _raw_validate_candidate(candidate, index=index)
        cid = candidate["candidate_id"]
        if cid in seen_candidate_ids:
            fail("duplicate_candidate_id", index=index, field="candidate_id")
        seen_candidate_ids.add(cid)
        if candidate["analysis_coverage"] == "grouped":
            grouped += 1
            functions.add(candidate["function_id"])
        else:
            ungrouped += 1

    cand_sum = raw["meta"]["candidate_summary"]
    if cand_sum["grouped"] != grouped:
        fail("candidate_summary_grouped")
    if cand_sum["ungrouped"] != ungrouped:
        fail("candidate_summary_ungrouped")
    if cand_sum["functions_with_candidates"] != len(functions):
        fail("candidate_summary_functions")

    seen_assessment_ids: set[str] = set()
    completed = yes = no = abstain = errors = not_requested = 0
    for index, assessment in enumerate(assessments):
        _raw_validate_assessment(assessment, index=index)
        aid = assessment["assessment_id"]
        if aid in seen_assessment_ids:
            fail("duplicate_assessment_id", index=index, field="assessment_id")
        seen_assessment_ids.add(aid)
        for cid in assessment["candidate_ids"]:
            if cid not in seen_candidate_ids:
                fail("unknown_candidate_ref", index=index, field="candidate_ids")
        status = assessment["execution_status"]
        if status == "completed":
            completed += 1
            verdict = assessment.get("verdict")
            if verdict == "yes":
                yes += 1
            elif verdict == "no":
                no += 1
            elif verdict == "abstain":
                abstain += 1
        elif status == "analysis_error":
            errors += 1
        elif status == "not_requested":
            not_requested += 1

    assess_sum = raw["meta"]["assessment_summary"]
    if assess_sum["completed"] != completed:
        fail("assessment_summary_completed")
    if assess_sum["yes"] != yes:
        fail("assessment_summary_yes")
    if assess_sum["no"] != no:
        fail("assessment_summary_no")
    if assess_sum["abstain"] != abstain:
        fail("assessment_summary_abstain")
    if assess_sum["analysis_errors"] != errors:
        fail("assessment_summary_errors")
    if assess_sum["not_requested"] != not_requested:
        fail("assessment_summary_not_requested")

    run_status = raw["meta"]["analysis_status"]
    if run_status == "not_requested":
        for index, assessment in enumerate(assessments):
            if assessment["execution_status"] != "not_requested":
                fail("analysis_status_inconsistent", index=index)


def _check_candidates(results: ScanResults) -> None:
    for index, candidate in enumerate(results.candidates):
        if candidate.discovery_method not in DISCOVERY_METHODS:
            fail("discovery_method_unsupported", index=index)
        if candidate.risk not in SUPPORTED_RISKS:
            fail("candidate_risk_domain", index=index)
        if candidate.line < 1:
            fail("candidate_line", index=index)
        for col_name, col_val in (
            ("col_start", candidate.col_start),
            ("col_end", candidate.col_end),
        ):
            if col_val is None:
                continue
            if not isinstance(col_val, int) or isinstance(col_val, bool) or col_val < 0:
                fail("candidate_column", index=index, field=col_name)


def _check_assessments(results: ScanResults) -> None:
    candidate_ids = {c.candidate_id for c in results.candidates}
    for index, assessment in enumerate(results.assessments):
        if assessment.execution_status == AssessmentExecutionStatus.COMPLETED:
            if assessment.verdict is None:
                fail("completed_without_verdict", index=index)
        elif assessment.verdict is not None:
            fail("verdict_with_unsuccessful_status", index=index)
        seen: set[str] = set()
        for cid in assessment.candidate_ids:
            if cid in seen:
                fail("duplicate_candidate_ref", index=index)
            seen.add(cid)
            if cid not in candidate_ids:
                fail("unknown_candidate_ref", index=index)


def _check_analysis_status(results: ScanResults) -> None:
    status = results.meta.analysis_status
    if status is None:
        fail("analysis_status")
    if not isinstance(status, RunAnalysisStatus):
        fail("analysis_status")
    if status == RunAnalysisStatus.NOT_REQUESTED and results.assessments:
        for assessment in results.assessments:
            if assessment.execution_status != AssessmentExecutionStatus.NOT_REQUESTED:
                fail("analysis_status_inconsistent")


def validate_scan_results_for_sarif(results: ScanResults) -> None:
    """Apply semantic checks beyond pydantic model validation."""
    if results.schema_version != PUBLIC_RESULT_SCHEMA_VERSION:
        fail("unsupported_schema_version")
    _check_candidates(results)
    _check_assessments(results)
    _check_analysis_status(results)


def load_scan_results_for_sarif(path: Path) -> ScanResults:
    """Load and validate a schema 1.3 canonical report for SARIF export.

    Validation guarantee
    --------------------
    Export integrity for SARIF-relevant evidence is enforced by
    ``validate_raw_evidence`` on the decoded JSON **before** pydantic model
    construction. That raw pass rejects string/bool/float integers, string/bool
    confidence, malformed nested required evidence, unsupported risk labels,
    duplicate assessment references, and inconsistent summary counts using the
    original JSON values.

    A subsequent non-strict ``ScanResults.model_validate(raw)`` step remains for
    compatibility with genuine canonical reports: pydantic v2 ``strict=True``
    rejects enum-valued fields such as ``analysis_coverage`` and
    ``analysis_status`` when they arrive as JSON strings (observed on Phase 1A
    and other reference reports). Do **not** interpret the model-validation
    step as strict/coercion-free validation of those enum fields; the raw
    checks are the export integrity guarantee for the fields listed above.

    Fields outside the raw export allowlist may still be subject to ordinary
    pydantic parsing during model construction. The scanner writer and
    canonical schema are not modified here.
    """
    raw = load_raw_json_object(path)
    validate_raw_evidence(raw)

    try:
        # Non-strict model validation after complete raw checks (see docstring).
        results = ScanResults.model_validate(raw)
    except ValidationError as exc:
        raise SarifExportError(
            f"canonical_schema_validation:{exc.error_count()}"
        ) from None

    validate_scan_results_for_sarif(results)
    return results


def candidate_evidence_snapshot(candidate: CandidateEvidence) -> dict[str, Any]:
    """Allowlisted candidate fields for tests and diagnostics (not SARIF export)."""
    return {
        "candidate_id": candidate.candidate_id,
        "file": candidate.file,
        "line": candidate.line,
        "symbol": candidate.symbol,
        "risk": candidate.risk,
        "discovery_method": candidate.discovery_method,
        "rule_id": candidate.rule_id,
        "function_id": candidate.function_id,
        "analysis_coverage": candidate.analysis_coverage.value,
    }
