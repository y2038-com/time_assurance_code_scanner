# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Pure conversion from ScanResults to a SARIF 2.1.0 document."""

from __future__ import annotations

from collections import Counter
from typing import Any

from report_renderer.sarif.errors import SarifExportError
from report_renderer.sarif.fingerprint import (
    FINGERPRINT_PROPERTY,
    build_tacs_partial_fingerprint,
)
from report_renderer.sarif.rules import build_rule_descriptors, resolve_rule_id
from report_renderer.sarif.safety import (
    LIMIT_ANALYSIS_MODE,
    LIMIT_ASSESSMENT_ID,
    LIMIT_CANDIDATE_ID,
    LIMIT_CONFIG_ID,
    LIMIT_FUNCTION_ID,
    LIMIT_HARDWARE_MODEL,
    LIMIT_MODEL,
    LIMIT_PROVIDER,
    LIMIT_REASONING,
    LIMIT_RISK,
    LIMIT_RULE_ID,
    LIMIT_SYMBOL,
    LIMIT_TIME_T_SIGNED,
    bound_result_message,
    fail,
    require_nonempty_str,
    require_scalar_env_value,
    safe_relative_rules_identity,
)
from report_renderer.sarif.uri import map_candidate_uri, validate_path_prefix
from tacs import __version__ as TACS_PACKAGE_VERSION
from tacs.core.schema import (
    AssessmentExecutionStatus,
    CandidateEvidence,
    ModelAssessment,
    ModelVerdict,
    ScanResults,
)

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/"
    "sarif-schema-2.1.0.json"
)
TOOL_NAME = "TACS"
TOOL_INFORMATION_URI = (
    "https://github.com/y2038-com/time_assurance_code_scanner"
)
QUALIFICATION_REVIEW = (
    "Findings are candidates for human review, not confirmed defects."
)
QUALIFICATION_CLEAN = (
    "A clean scan does not establish that the code is free of time rollover risks."
)
COLUMN_KIND = "unicodeCodePoints"


def _assessment_index(
    assessments: list[ModelAssessment],
) -> dict[str, list[ModelAssessment]]:
    """Map candidate_id -> assessments in canonical input order (stable)."""
    index: dict[str, list[ModelAssessment]] = {}
    for assessment in assessments:
        for candidate_id in assessment.candidate_ids:
            index.setdefault(candidate_id, []).append(assessment)
    return index


def _assessment_availability(
    *,
    run_status: str | None,
    linked: list[ModelAssessment],
) -> str:
    if not linked:
        if run_status == "not_requested":
            return "not_requested"
        return "missing"
    statuses = {a.execution_status for a in linked}
    has_completed = AssessmentExecutionStatus.COMPLETED in statuses
    has_error = AssessmentExecutionStatus.ANALYSIS_ERROR in statuses
    has_not_req = AssessmentExecutionStatus.NOT_REQUESTED in statuses
    if has_completed and (has_error or has_not_req):
        return "mixed"
    if has_completed:
        return "associated"
    if has_error and has_not_req:
        return "mixed"
    if has_error:
        return "analysis_error"
    if has_not_req:
        return "not_requested"
    return "associated"


def _summarize_assessments(linked: list[ModelAssessment], availability: str) -> str:
    if availability == "not_requested" and not linked:
        return "LLM analysis was not requested"
    if availability == "missing":
        return "no associated model assessment"
    if not linked:
        return "no associated model assessment"

    counts: Counter[str] = Counter()
    for assessment in linked:
        status = assessment.execution_status
        if status == AssessmentExecutionStatus.ANALYSIS_ERROR:
            counts["analysis error"] += 1
        elif status == AssessmentExecutionStatus.NOT_REQUESTED:
            counts["not requested"] += 1
        elif status == AssessmentExecutionStatus.COMPLETED:
            verdict = assessment.verdict
            if verdict == ModelVerdict.YES:
                counts["yes"] += 1
            elif verdict == ModelVerdict.NO:
                counts["no"] += 1
            elif verdict == ModelVerdict.ABSTAIN:
                counts["abstain"] += 1
            else:
                counts["completed without verdict"] += 1

    # Stable label order for deterministic messages.
    order = (
        "yes",
        "no",
        "abstain",
        "analysis error",
        "not requested",
        "completed without verdict",
    )
    parts = [f"{counts[label]} {label}" for label in order if counts[label]]
    summary = ", ".join(parts)
    if len(linked) == 1:
        only = linked[0]
        if only.execution_status == AssessmentExecutionStatus.COMPLETED:
            if only.verdict == ModelVerdict.YES:
                return (
                    "associated model verdict is yes "
                    "(not a human-confirmed defect)"
                )
            if only.verdict == ModelVerdict.NO:
                return "associated model verdict is no"
            if only.verdict == ModelVerdict.ABSTAIN:
                return "associated model assessment abstained"
        if only.execution_status == AssessmentExecutionStatus.ANALYSIS_ERROR:
            return "associated model assessment execution status is analysis_error"
        if only.execution_status == AssessmentExecutionStatus.NOT_REQUESTED:
            return "associated model assessment was not_requested"
    return f"Associated model assessments: {summary}."


def _result_message(candidate: CandidateEvidence, assessment_text: str) -> str:
    rule = candidate.rule_id or f"discovery:{candidate.discovery_method}"
    descriptive = (
        f"TACS review candidate: {candidate.symbol} "
        f"(rule {rule}, risk {candidate.risk})."
    )
    return bound_result_message(
        descriptive=descriptive,
        assessment_text=assessment_text,
        qualification=QUALIFICATION_REVIEW,
    )


def _sarif_region(candidate: CandidateEvidence) -> dict[str, Any]:
    """Build a SARIF region from candidate location fields.

    Candidate ``col_start`` / ``col_end`` are observed as 0-based half-open
    Unicode code-point offsets on the source line (Python ``str`` indexes /
    regex ``match.start()`` / ``match.end()``). SARIF run ``columnKind`` is
    declared as ``unicodeCodePoints``. Columns convert to 1-based exclusive-end
    SARIF only when both are present and form a valid half-open range;
    otherwise columns are omitted rather than invented or repaired.
    """
    region: dict[str, Any] = {"startLine": candidate.line}
    start = candidate.col_start
    end = candidate.col_end
    if start is None and end is None:
        return region
    if start is None or end is None:
        # Partial pairs are unsupported; omit columns rather than invent.
        return region
    if not isinstance(start, int) or isinstance(start, bool):
        fail("candidate_column", field="col_start")
    if not isinstance(end, int) or isinstance(end, bool):
        fail("candidate_column", field="col_end")
    if start < 0 or end < 0 or end <= start:
        fail("candidate_column_range")
    region["startColumn"] = start + 1
    region["endColumn"] = end + 1
    return region


def _assessment_property(assessment: ModelAssessment) -> dict[str, Any]:
    props: dict[str, Any] = {
        "assessmentId": require_nonempty_str(
            assessment.assessment_id,
            category="assessment_id",
            limit=LIMIT_ASSESSMENT_ID,
        ),
        "executionStatus": assessment.execution_status.value,
    }
    if assessment.verdict is not None:
        props["verdict"] = assessment.verdict.value
    if assessment.confidence is not None:
        props["confidence"] = assessment.confidence
    if assessment.analysis_mode:
        props["analysisMode"] = require_nonempty_str(
            assessment.analysis_mode,
            category="analysis_mode",
            limit=LIMIT_ANALYSIS_MODE,
        )
    if assessment.function_id:
        props["functionId"] = require_nonempty_str(
            assessment.function_id,
            category="assessment_function_id",
            limit=LIMIT_FUNCTION_ID,
        )
    return props


def _result_properties(
    candidate: CandidateEvidence,
    *,
    linked: list[ModelAssessment],
    run_status: str | None,
) -> dict[str, Any]:
    availability = _assessment_availability(run_status=run_status, linked=linked)
    props: dict[str, Any] = {
        "tacsCandidateId": require_nonempty_str(
            candidate.candidate_id,
            category="candidate_id",
            limit=LIMIT_CANDIDATE_ID,
        ),
        "tacsDiscoveryMethod": require_nonempty_str(
            candidate.discovery_method,
            category="discovery_method",
            limit=64,
        ),
        "tacsRisk": require_nonempty_str(
            candidate.risk, category="candidate_risk", limit=LIMIT_RISK
        ),
        "tacsSymbol": require_nonempty_str(
            candidate.symbol, category="candidate_symbol", limit=LIMIT_SYMBOL
        ),
        "tacsAnalysisCoverage": candidate.analysis_coverage.value,
        "tacsAssessmentAvailability": availability,
        "tacsAssessments": [_assessment_property(a) for a in linked],
    }
    if candidate.function_id:
        props["tacsFunctionId"] = require_nonempty_str(
            candidate.function_id,
            category="function_id",
            limit=LIMIT_FUNCTION_ID,
        )
    if candidate.rule_id:
        props["tacsCatalogRuleId"] = require_nonempty_str(
            candidate.rule_id,
            category="rule_id",
            limit=LIMIT_RULE_ID,
        )
    return props


def _run_properties(results: ScanResults) -> dict[str, Any]:
    meta = results.meta
    env = meta.environment_config
    props: dict[str, Any] = {
        "tacsReportSchemaVersion": results.schema_version,
        "tacsRendererPackageVersion": TACS_PACKAGE_VERSION,
        "tacsAnalysisStatus": meta.analysis_status.value if meta.analysis_status else None,
        "tacsQualifications": [QUALIFICATION_REVIEW, QUALIFICATION_CLEAN],
    }
    if meta.llm_provider is not None:
        props["tacsLlmProvider"] = require_nonempty_str(
            str(meta.llm_provider), category="llm_provider", limit=LIMIT_PROVIDER
        )
    if meta.model is not None:
        props["tacsModel"] = require_nonempty_str(
            str(meta.model), category="model", limit=LIMIT_MODEL
        )
    if meta.reasoning_effort is not None:
        props["tacsReasoningEffort"] = require_nonempty_str(
            str(meta.reasoning_effort),
            category="reasoning_effort",
            limit=LIMIT_REASONING,
        )
    if isinstance(env, dict):
        if "config_id" in env and env["config_id"] is not None:
            props["tacsTargetConfigId"] = require_scalar_env_value(
                env["config_id"],
                expected=str,
                field="config_id",
                limit=LIMIT_CONFIG_ID,
            )
        if "hardware_model" in env and env["hardware_model"] is not None:
            props["tacsHardwareModel"] = require_scalar_env_value(
                env["hardware_model"],
                expected=str,
                field="hardware_model",
                limit=LIMIT_HARDWARE_MODEL,
            )
        if "time_t_size_bits" in env and env["time_t_size_bits"] is not None:
            bits = require_scalar_env_value(
                env["time_t_size_bits"], expected=int, field="time_t_size_bits"
            )
            # Width must be a positive exact integer; full env-schema enums
            # remain outside SARIF rendering.
            if bits < 1:
                fail("target_config_time_t_width", field="time_t_size_bits")
            props["tacsTimeTSizeBits"] = bits
        if "time_t_signed" in env and env["time_t_signed"] is not None:
            # Canonical env configs use string signedness (e.g. "signed"),
            # not a JSON boolean.
            props["tacsTimeTSigned"] = require_scalar_env_value(
                env["time_t_signed"],
                expected=str,
                field="time_t_signed",
                limit=LIMIT_TIME_T_SIGNED,
            )
    rules_identity = safe_relative_rules_identity(meta.rules_path)
    if rules_identity is not None:
        props["tacsRulesPath"] = rules_identity
    return {k: v for k, v in props.items() if v is not None}


def _build_result(
    candidate: CandidateEvidence,
    *,
    path_prefix: str | None,
    rule_index_by_id: dict[str, int],
    linked: list[ModelAssessment],
    run_status: str | None,
) -> dict[str, Any]:
    rule_id = resolve_rule_id(candidate)
    if rule_id not in rule_index_by_id:
        fail("missing_rule_descriptor")
    artifact_uri = map_candidate_uri(candidate.file, path_prefix)
    availability = _assessment_availability(run_status=run_status, linked=linked)
    message = _result_message(
        candidate, _summarize_assessments(linked, availability)
    )
    fingerprint = build_tacs_partial_fingerprint(
        artifact_uri=artifact_uri,
        rule_id=rule_id,
        discovery_method=candidate.discovery_method,
        symbol=candidate.symbol,
        line=candidate.line,
        candidate_id=candidate.candidate_id,
    )
    return {
        "ruleId": rule_id,
        "ruleIndex": rule_index_by_id[rule_id],
        "level": "note",
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri},
                    "region": _sarif_region(candidate),
                }
            }
        ],
        "partialFingerprints": {FINGERPRINT_PROPERTY: fingerprint},
        "properties": _result_properties(
            candidate, linked=linked, run_status=run_status
        ),
    }


def convert_scan_results_to_sarif(
    results: ScanResults,
    *,
    path_prefix: str | None = None,
) -> dict[str, Any]:
    """Convert a validated schema 1.3 ``ScanResults`` document to SARIF 2.1.0.

    Emits exactly one result per canonical candidate. Does not consult the
    filesystem, rule catalog files, LLM clients, or network.

    ``path_prefix``:
    - ``None``: omitted; no additional path component.
    - ``""``: invalid (explicit empty).
    - otherwise: validated once before any candidate mapping.
    """
    # Validate prefix even when there are zero candidates (D11).
    validate_path_prefix(path_prefix)

    rules = build_rule_descriptors(results.candidates)
    rule_index_by_id = {rule["id"]: index for index, rule in enumerate(rules)}
    linked_by_candidate = _assessment_index(list(results.assessments))
    run_status = (
        results.meta.analysis_status.value if results.meta.analysis_status else None
    )

    sarif_results: list[dict[str, Any]] = []
    for index, candidate in enumerate(results.candidates):
        try:
            sarif_results.append(
                _build_result(
                    candidate,
                    path_prefix=path_prefix,
                    rule_index_by_id=rule_index_by_id,
                    linked=linked_by_candidate.get(candidate.candidate_id, []),
                    run_status=run_status,
                )
            )
        except SarifExportError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise SarifExportError(
                f"candidate_mapping_failed:index={index}:{type(exc).__name__}"
            ) from None

    if len(sarif_results) != len(results.candidates):
        fail("result_count_mismatch")

    driver: dict[str, Any] = {
        "name": TOOL_NAME,
        "informationUri": TOOL_INFORMATION_URI,
        "fullDescription": {
            "text": (
                f"{QUALIFICATION_REVIEW} {QUALIFICATION_CLEAN} "
                "SARIF results are a derived inventory of deterministic TACS "
                "candidates for human review."
            )
        },
        "rules": rules,
    }

    run: dict[str, Any] = {
        "tool": {"driver": driver},
        "columnKind": COLUMN_KIND,
        "conversion": {
            "tool": {
                "driver": {
                    "name": "tacs render --format sarif",
                    "version": TACS_PACKAGE_VERSION,
                    "informationUri": TOOL_INFORMATION_URI,
                }
            }
        },
        "results": sarif_results,
        "properties": _run_properties(results),
    }

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [run],
    }
