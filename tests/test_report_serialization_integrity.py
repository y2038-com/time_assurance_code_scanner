# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Canonical report serialization integrity (issue #66).

The canonical report is either complete and valid or it is not published:
no record is silently omitted or substituted, metadata is never replaced, and
a failed publication leaves any existing destination byte-identical.
"""

from __future__ import annotations

import copy
import json
import math
import multiprocessing
import os
import shutil
import stat
import traceback
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

import tacs.batch_repo_scan as brs
import tacs.batch_scan_repos as bsr
from tacs.cli import app
from tacs.core import report_writer
from tacs.core.candidate_evidence import summarize_serialized_candidates
from tacs.core.include_patterns import (
    DEFAULT_EXCLUDE_PATTERNS,
    DEFAULT_INCLUDE_PATTERNS,
)
from tacs.core.model_assessment import (
    assessment_to_public_dict,
    canonical_assessment_to_public_dict,
    summarize_serialized_assessments,
)
from tacs.core.pipeline import ScanningPipeline
from tacs.core.report_writer import (
    ReportPublicationError,
    ReportSerializationError,
    serialize_public_report,
    temporary_report_paths,
    write_public_report,
)
from tacs.core.schema import (
    PUBLIC_RESULT_SCHEMA_VERSION,
    AnalysisCoverage,
    AssessmentExecutionStatus,
    CandidateEvidence,
    Finding,
    Metrics,
    ModelAssessment,
    ModelVerdict,
    RunAnalysisStatus,
    ScanMetadata,
    ScanResults,
    Y2038Issue,
)

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "src" / "tacs" / "rules" / "y2038_sample_rules.json"
CI_ENV_CONFIG = REPO / "configs" / "ci.ilp32_signed_32bit.env_config.json"
PATTERNS = REPO / "tests" / "patterns"
SCANNER = REPO / "src" / "tacs" / "python" / "y2038scan_fast_json_group.py"

HAS_FORK = "fork" in multiprocessing.get_all_start_methods()
POSIX = os.name == "posix"
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0

#: Synthetic marker standing in for sensitive content (source, ids, secrets).
SENTINEL = "SYNTHETIC-SENSITIVE-7f3a9c"
PREVIOUS_REPORT = b'{"previous": "valid report"}\n'

SOURCE = """#include <time.h>

int measure_window(void) {
    time_t now = time(NULL);
    return (int)now;
}
"""


# --- builders -----------------------------------------------------------------


def _metrics() -> Metrics:
    return Metrics(
        total_files=1,
        total_lines=10,
        total_chars=100,
        total_words=20,
        max_line_length=40,
        avg_line_length=10.0,
        max_file_length=10,
        avg_file_length=10.0,
    )


def _candidate(index: int, function_id: str | None = "a.c@f:1-9") -> CandidateEvidence:
    return CandidateEvidence(
        candidate_id=f"a.c:{index}:1-6:high:time_t",
        file="a.c",
        line=index,
        col_start=1,
        col_end=6,
        symbol="time_t",
        risk="high",
        one_line_snippet="time_t t;",
        discovery_method="catalog_symbol_match",
        function_id=function_id,
        analysis_coverage=(
            AnalysisCoverage.GROUPED if function_id else AnalysisCoverage.UNGROUPED
        ),
    )


def _finding(line: int, function_id: str | None = "a.c@f:1-9") -> Finding:
    return Finding(
        file="a.c",
        region={"start_line": line, "end_line": line},
        lines=[line],
        symbol="time_t",
        confidence=0.0,
        reason="LLM disabled (--llm none)",
        source_snippet="time_t t;",
        y2038_issue=Y2038Issue.ABSTAIN,
        function_id=function_id,
    )


def _assessment(
    index: int,
    status: AssessmentExecutionStatus,
    verdict: ModelVerdict | None,
    reason: str | None,
    confidence: float | None = None,
) -> ModelAssessment:
    return ModelAssessment(
        assessment_id=f"assessment:a.c@f{index}:1-9",
        function_id=f"a.c@f{index}:1-9",
        candidate_ids=[f"a.c:{index}:1-6:high:time_t"],
        execution_status=status,
        verdict=verdict,
        confidence=confidence,
        reason=reason,
    )


def _results(
    *,
    llm: bool = False,
    analysis_status: RunAnalysisStatus | None = None,
) -> ScanResults:
    candidates = [_candidate(1), _candidate(2), _candidate(3, function_id=None)]
    findings = [_finding(1), _finding(2, function_id=None), _finding(3, function_id="  ")]
    assessments: list[ModelAssessment] = []
    if llm:
        assessments = [
            _assessment(1, AssessmentExecutionStatus.COMPLETED, ModelVerdict.YES, "rolls over", 0.9),
            _assessment(2, AssessmentExecutionStatus.COMPLETED, ModelVerdict.NO, "safe", 0.8),
            _assessment(
                3,
                AssessmentExecutionStatus.COMPLETED,
                ModelVerdict.ABSTAIN,
                "needs  header\n from /home/someone/x.h",
                0.4,
            ),
            _assessment(4, AssessmentExecutionStatus.ANALYSIS_ERROR, None, "Invalid model output"),
            _assessment(5, AssessmentExecutionStatus.NOT_REQUESTED, None, None),
        ]
    meta = ScanMetadata(
        root=".",
        rules_path="rules.json",
        model="synthetic-model" if llm else "none",
        llm_provider="openai" if llm else "none",
        confidence_floor=0.85,
        metrics=_metrics(),
        timestamp="2026-01-01T00:00:00Z",
        analysis_status=analysis_status
        or (RunAnalysisStatus.COMPLETE if llm else RunAnalysisStatus.NOT_REQUESTED),
    )
    return ScanResults(
        schema_version=PUBLIC_RESULT_SCHEMA_VERSION,
        meta=meta,
        candidates=candidates,
        assessments=assessments,
        findings=findings,
    )


def _legacy_text(results: ScanResults) -> str:
    """The pre-#66 writer's normal (non-fallback) output for valid inputs."""

    def finding_row(finding: Finding) -> dict[str, Any]:
        row = finding.model_dump()
        fid = row.get("function_id")
        if fid is None or (isinstance(fid, str) and not fid.strip()):
            row["function_id"] = "unknown"
        elif not isinstance(fid, str):
            row["function_id"] = str(fid)
        return row

    cand_rows = [c.model_dump() for c in results.candidates]
    assessment_rows = [assessment_to_public_dict(a) for a in results.assessments]
    finding_rows = [finding_row(f) for f in results.findings]
    meta = results.meta.model_dump()
    meta["candidate_summary"] = summarize_serialized_candidates(
        cand_rows, findings_count=len(finding_rows)
    ).model_dump()
    meta["assessment_summary"] = summarize_serialized_assessments(
        assessment_rows, findings_count=len(finding_rows)
    ).model_dump()
    out = {
        "schema_version": results.schema_version or PUBLIC_RESULT_SCHEMA_VERSION,
        "meta": meta,
        "candidates": cand_rows,
        "assessments": assessment_rows,
        "findings": finding_rows,
    }
    return json.dumps(out, indent=2)


def _scan_results(root: Path, work: Path) -> ScanResults:
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(CI_ENV_CONFIG),
    )
    mp = pytest.MonkeyPatch()
    try:
        mp.chdir(work)
        return pipeline.scan(
            root_path=str(root),
            rules_path=str(RULES),
            include_patterns=list(DEFAULT_INCLUDE_PATTERNS),
            exclude_patterns=list(DEFAULT_EXCLUDE_PATTERNS),
            min_risk="medium",
        )
    finally:
        mp.undo()


@pytest.fixture(scope="module")
def fixture_results(tmp_path_factory) -> ScanResults:
    return _scan_results(PATTERNS, tmp_path_factory.mktemp("serialization-fixture"))


def _leftovers(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir() if p.name.endswith(".tmp"))


def _assert_not_published(results: ScanResults, tmp_path: Path, match: str) -> ReportSerializationError:
    """Fail for both an absent and an existing destination; publish nothing."""
    absent = tmp_path / "absent" / "findings.json"
    absent.parent.mkdir()
    with pytest.raises(ReportSerializationError, match=match):
        write_public_report(results, absent)
    assert not absent.exists()
    assert _leftovers(absent.parent) == []

    existing = tmp_path / "existing" / "findings.json"
    existing.parent.mkdir()
    existing.write_bytes(PREVIOUS_REPORT)
    with pytest.raises(ReportSerializationError, match=match) as info:
        write_public_report(results, existing)
    assert existing.read_bytes() == PREVIOUS_REPORT
    assert _leftovers(existing.parent) == []
    return info.value


def _dump_patch(monkeypatch, model: type, target: Any, replacement):
    """Make ``model.model_dump`` behave differently for one instance only."""
    original = model.model_dump

    def model_dump(self, *args, **kwargs):
        if self is target:
            return replacement(original, self, *args, **kwargs)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(model, "model_dump", model_dump)


def _raise_sensitive(*_args, **_kwargs):
    raise ValueError(f"cannot serialize {SENTINEL}")


# --- successful reports ---------------------------------------------------------


def test_fixture_scan_report_is_complete_and_matches_the_previous_writer(
    fixture_results: ScanResults, tmp_path: Path
):
    out = tmp_path / "findings.json"
    before = fixture_results.model_dump()

    ScanningPipeline.__new__(ScanningPipeline).save_results(fixture_results, str(out))

    text = out.read_text(encoding="utf-8")
    assert text == _legacy_text(fixture_results)
    assert fixture_results.model_dump() == before, "input models were mutated"
    data = json.loads(text)
    ScanResults.model_validate(data)
    meta = data["meta"]
    assert data["schema_version"] == "1.3"
    assert (meta["metrics"]["total_files"], meta["metrics"]["total_lines"]) == (17, 4607)
    # Issue #45 adds two external-interface candidates for the existing
    # ioctl calls in test_migration_patterns.c. Earlier identities remain.
    assert len(data["candidates"]) == meta["candidate_summary"]["total"] == 1144
    assert meta["candidate_summary"]["functions_with_candidates"] == 446
    assert len(data["findings"]) == meta["candidate_summary"]["findings"] == 446
    assert data["assessments"] == [] and meta["assessment_summary"]["total"] == 0
    assert (meta["llm_provider"], meta["model"]) == ("none", "none")
    assert meta["analysis_status"] == "not_requested"


def test_zero_candidate_report(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "math_only.c").write_text("int add(int a, int b) { return a + b; }\n")
    results = _scan_results(src, tmp_path)
    out = tmp_path / "findings.json"

    write_public_report(results, out)

    data = json.loads(out.read_text(encoding="utf-8"))
    ScanResults.model_validate(data)
    assert data["candidates"] == data["assessments"] == data["findings"] == []
    assert data["meta"]["candidate_summary"]["total"] == 0
    assert out.read_text(encoding="utf-8") == _legacy_text(results)


@pytest.mark.parametrize(
    "status",
    [RunAnalysisStatus.COMPLETE, RunAnalysisStatus.PARTIAL, RunAnalysisStatus.FAILED],
)
def test_llm_assisted_report_keeps_abstentions_and_analysis_errors(status, tmp_path: Path):
    results = _results(llm=True, analysis_status=status)
    out = tmp_path / "findings.json"

    write_public_report(results, out)

    text = out.read_text(encoding="utf-8")
    assert text == _legacy_text(results)
    data = json.loads(text)
    ScanResults.model_validate(data)
    assert data["meta"]["analysis_status"] == status.value
    summary = data["meta"]["assessment_summary"]
    assert (summary["total"], summary["completed"]) == (5, 3)
    assert (summary["yes"], summary["no"], summary["abstain"]) == (1, 1, 1)
    assert (summary["analysis_errors"], summary["not_requested"]) == (1, 1)
    statuses = [a["execution_status"] for a in data["assessments"]]
    assert statuses == ["completed"] * 3 + ["analysis_error", "not_requested"]
    assert data["assessments"][3]["verdict"] is None


def test_assessment_sanitization_is_preserved(tmp_path: Path):
    results = _results(llm=True)
    out = tmp_path / "findings.json"

    write_public_report(results, out)

    row = json.loads(out.read_text(encoding="utf-8"))["assessments"][2]
    assert list(row) == [
        "assessment_id",
        "function_id",
        "candidate_ids",
        "execution_status",
        "verdict",
        "confidence",
        "reason",
        "analysis_mode",
    ]
    assert row["reason"] == "needs header from <path>"


def test_finding_function_id_normalization_without_mutating_inputs(tmp_path: Path):
    results = _results()
    before = copy.deepcopy(results.model_dump())
    out = tmp_path / "findings.json"

    write_public_report(results, out)

    rows = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert [r["function_id"] for r in rows] == ["a.c@f:1-9", "unknown", "unknown"]
    assert results.findings[1].function_id is None
    assert results.model_dump() == before


def test_summaries_are_recomputed_from_the_written_rows(tmp_path: Path):
    results = _results(llm=True)
    results.meta.candidate_summary = None
    out = tmp_path / "findings.json"

    write_public_report(results, out)

    meta = json.loads(out.read_text(encoding="utf-8"))["meta"]
    assert meta["candidate_summary"] == {
        "total": 3,
        "grouped": 2,
        "ungrouped": 1,
        "functions_with_candidates": 1,
        "findings": 3,
    }
    assert meta["assessment_summary"]["findings"] == 3


def test_legitimate_empty_collections_are_published(tmp_path: Path):
    results = _results()
    results.candidates = []
    results.findings = []
    out = tmp_path / "findings.json"

    write_public_report(results, out)

    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["candidates"] == data["findings"] == data["assessments"] == []


def test_serialized_text_is_what_is_written(tmp_path: Path):
    results = _results(llm=True)
    out = tmp_path / "findings.json"

    write_public_report(results, out)

    assert out.read_text(encoding="utf-8") == serialize_public_report(results)


# --- record and metadata failures ---------------------------------------------


def test_candidate_conversion_failure_aborts(monkeypatch, tmp_path: Path):
    results = _results()
    _dump_patch(monkeypatch, CandidateEvidence, results.candidates[1], _raise_sensitive)

    error = _assert_not_published(results, tmp_path, r"candidates\[1\] \(ValueError\)")

    assert str(error) == "canonical report serialization failed: candidates[1] (ValueError)"


def test_assessment_conversion_failure_aborts(monkeypatch, tmp_path: Path):
    results = _results(llm=True)
    _dump_patch(monkeypatch, ModelAssessment, results.assessments[3], _raise_sensitive)

    _assert_not_published(results, tmp_path, r"assessments\[3\] \(ValueError\)")


def test_strict_assessment_conversion_does_not_fall_back(monkeypatch):
    assessment = _results(llm=True).assessments[0]
    _dump_patch(monkeypatch, ModelAssessment, assessment, _raise_sensitive)

    # The lenient helper recovers an apparently valid row with the original id.
    lenient = assessment_to_public_dict(assessment)
    assert lenient["assessment_id"] == assessment.assessment_id
    assert lenient["execution_status"] == "completed"

    with pytest.raises(ValueError):
        canonical_assessment_to_public_dict(assessment)


def test_strict_assessment_conversion_never_invents_an_analysis_error(monkeypatch):
    assessment = _results(llm=True).assessments[0]

    def without_status(original, self, *args, **kwargs):
        row = original(self, *args, **kwargs)
        row.pop("execution_status")
        return row

    _dump_patch(monkeypatch, ModelAssessment, assessment, without_status)

    assert assessment_to_public_dict(assessment)["execution_status"] == "analysis_error"
    with pytest.raises(ValueError, match="execution_status"):
        canonical_assessment_to_public_dict(assessment)


def test_strict_assessment_conversion_rejects_non_models():
    class LooksLikeAnAssessment:
        assessment_id = "assessment:x"
        function_id = "x"
        candidate_ids = ("a.c:1:1-6:high:time_t",)
        execution_status = "completed"
        verdict = "yes"
        confidence = 0.5
        reason = "ok"
        analysis_mode = "function_first"

    with pytest.raises(TypeError):
        canonical_assessment_to_public_dict(LooksLikeAnAssessment())


def test_finding_conversion_failure_aborts(monkeypatch, tmp_path: Path):
    results = _results()
    _dump_patch(monkeypatch, Finding, results.findings[2], _raise_sensitive)

    _assert_not_published(results, tmp_path, r"findings\[2\] \(ValueError\)")


def test_metadata_conversion_failure_aborts(monkeypatch, tmp_path: Path):
    results = _results()
    _dump_patch(monkeypatch, ScanMetadata, results.meta, _raise_sensitive)

    _assert_not_published(results, tmp_path, r"meta \(ValueError\)")


@pytest.mark.parametrize("collection", ["candidates", "assessments", "findings"])
def test_malformed_replacement_record_aborts(collection, tmp_path: Path):
    results = _results(llm=True)
    getattr(results, collection)[0] = {"candidate_id": "x"}

    _assert_not_published(results, tmp_path, rf"{collection}\[0\] \(unexpected record type\)")


def test_degraded_finding_row_aborts(monkeypatch, tmp_path: Path):
    results = _results()
    monkeypatch.setattr(report_writer, "_finding_row", lambda finding: 0)

    _assert_not_published(results, tmp_path, r"findings\[0\] \(row is not an object\)")


def test_empty_candidate_row_aborts(monkeypatch, tmp_path: Path):
    results = _results()
    _dump_patch(monkeypatch, CandidateEvidence, results.candidates[0], lambda *a, **k: {})

    _assert_not_published(results, tmp_path, r"candidates\[0\] \(candidate_id does not match")


@pytest.mark.parametrize("change", ["altered", "missing"])
def test_wrong_serialized_candidate_identity_aborts(change, monkeypatch, tmp_path: Path):
    results = _results()

    def wrong_identity(original, self, *args, **kwargs):
        row = original(self, *args, **kwargs)
        if change == "altered":
            row["candidate_id"] = f"a.c:99:{SENTINEL}"
        else:
            del row["candidate_id"]
        return row

    _dump_patch(monkeypatch, CandidateEvidence, results.candidates[2], wrong_identity)

    error = _assert_not_published(results, tmp_path, r"candidates\[2\] \(candidate_id does not match")
    assert SENTINEL not in str(error)
    assert results.candidates[2].candidate_id not in str(error)


def test_duplicated_candidate_row_with_unchanged_count_aborts(monkeypatch, tmp_path: Path):
    results = _results()
    first = results.candidates[0]
    _dump_patch(
        monkeypatch,
        CandidateEvidence,
        results.candidates[1],
        lambda original, self, *a, **k: original(first, *a, **k),
    )

    _assert_not_published(results, tmp_path, r"candidates\[1\] \(candidate_id does not match")


def test_reordered_assessment_rows_abort(monkeypatch, tmp_path: Path):
    results = _results(llm=True)
    real = report_writer.canonical_assessment_to_public_dict
    order = {id(a): i for i, a in enumerate(results.assessments)}
    swapped = {0: 1, 1: 0}

    def reordered(assessment):
        index = order[id(assessment)]
        return real(results.assessments[swapped.get(index, index)])

    monkeypatch.setattr(report_writer, "canonical_assessment_to_public_dict", reordered)

    _assert_not_published(results, tmp_path, r"assessments\[0\] \(assessment_id does not match")


@pytest.mark.parametrize("collection", ["candidates", "assessments", "findings"])
def test_missing_or_null_collection_aborts(collection, tmp_path: Path):
    results = _results(llm=True)
    setattr(results, collection, None)

    _assert_not_published(results, tmp_path, rf"{collection} collection is missing or not a list")


def test_non_json_value_in_any_field_aborts(tmp_path: Path):
    results = _results()
    results.findings[0].issues = [{"type": "y2038", "detail": {SENTINEL}}]

    error = _assert_not_published(results, tmp_path, r"encoding \(TypeError\)")
    assert SENTINEL not in str(error)


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
def test_nan_and_infinity_are_rejected(value, tmp_path: Path):
    results = _results()
    results.findings[0].issues = [{"type": "y2038", "score": value}]

    _assert_not_published(results, tmp_path, r"encoding \(ValueError\)")


def _rendered(error: BaseException) -> str:
    return "".join(traceback.format_exception(type(error), error, error.__traceback__))


def test_wrong_typed_field_value_fails_at_serialization(tmp_path: Path, recwarn):
    results = _results()
    results.findings[0].confidence = f"not a number {SENTINEL}"

    error = _assert_not_published(results, tmp_path, r"findings\[0\] \(PydanticSerializationError\)")
    assert SENTINEL not in _rendered(error)
    assert not [w for w in recwarn if SENTINEL in str(w.message)]


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("findings", "confidence", "0.5"),
        ("candidates", "line", "7"),
        ("assessments", "confidence", "0.9"),
        ("meta", "confidence_floor", "0.85"),
    ],
)
def test_serializer_warning_aborts_even_when_validation_would_coerce(
    section, field, value, tmp_path: Path, recwarn
):
    results = _results(llm=True)
    record = results.meta if section == "meta" else getattr(results, section)[0]
    model = type(record)
    setattr(record, field, value)

    # Lax validation would quietly turn the string back into a number.
    row = record.model_dump(warnings=False)
    assert row[field] == value
    assert getattr(model.model_validate(row), field) == float(value)

    label = "meta" if section == "meta" else rf"{section}\[0\]"
    _assert_not_published(results, tmp_path, rf"{label} \(PydanticSerializationError\)")
    assert not [w for w in recwarn if value in str(w.message)]


def test_document_failing_public_validation_aborts(tmp_path: Path):
    results = _results()
    results.findings[0].confidence = 5.0

    _assert_not_published(
        results,
        tmp_path,
        r"public schema validation, 1 error\(s\); first at findings\[0\]\.confidence \(less_than_equal\)$",
    )


def test_validation_error_location_never_discloses_dictionary_keys(tmp_path: Path):
    results = _results()
    results.findings[0].region["SYNTHETIC_SECRET_TOKEN"] = None

    error = _assert_not_published(
        results,
        tmp_path,
        r"first at findings\[0\]\.region\.<nested> \(int_type\)$",
    )
    assert "SYNTHETIC_SECRET_TOKEN" not in _rendered(error)


def test_validation_error_formatting_redacts_unknown_names_and_types():
    from pydantic import ValidationError
    from pydantic_core import PydanticCustomError

    describe = report_writer._describe_validation_error
    unknown_type = ValidationError.from_exception_data(
        "ScanResults",
        [
            {
                "type": PydanticCustomError("SYNTHETIC_SECRET_TOKEN", f"bad {SENTINEL}"),
                "loc": ("SYNTHETIC_SECRET_TOKEN", 0),
                "input": SENTINEL,
            }
        ],
    )
    assert describe(unknown_type) == "1 error(s); first at <document> (unknown)"

    extra_key = ValidationError.from_exception_data(
        "ScanResults",
        [{"type": "extra_forbidden", "loc": ("candidates", 3, "SYNTHETIC_SECRET_TOKEN"), "input": SENTINEL}],
    )
    assert describe(extra_key) == "1 error(s); first at candidates[3].<nested> (extra_forbidden)"

    meta_key = ValidationError.from_exception_data(
        "ScanResults",
        [{"type": "int_type", "loc": ("meta", "metrics", "SYNTHETIC_SECRET_TOKEN"), "input": SENTINEL}],
    )
    assert describe(meta_key) == "1 error(s); first at meta.metrics.<nested> (int_type)"


# --- construction boundary ------------------------------------------------------


@pytest.mark.parametrize(("collection", "id_field"), [("candidates", "candidate_id"), ("assessments", "assessment_id")])
def test_record_missing_its_identity_attribute_aborts(collection, id_field, tmp_path: Path):
    results = _results(llm=True)
    record = getattr(results, collection)[1]
    delattr(record, id_field)

    _assert_not_published(results, tmp_path, rf"{collection}\[1\] \({id_field} is missing\)$")


@pytest.mark.parametrize(
    ("helper", "label"),
    [
        ("summarize_serialized_candidates", "candidate_summary"),
        ("summarize_serialized_assessments", "assessment_summary"),
    ],
)
def test_summary_reconciliation_exception_aborts(helper, label, monkeypatch, tmp_path: Path):
    monkeypatch.setattr(report_writer, helper, _raise_sensitive)

    error = _assert_not_published(_results(llm=True), tmp_path, rf"{label} reconciliation \(ValueError\)$")
    assert SENTINEL not in _rendered(error)


def test_summary_serialization_exception_aborts(monkeypatch, tmp_path: Path):
    from tacs.core.schema import AssessmentSummary

    monkeypatch.setattr(AssessmentSummary, "model_dump", _raise_sensitive)

    error = _assert_not_published(_results(llm=True), tmp_path, r"assessment_summary \(ValueError\)$")
    assert SENTINEL not in _rendered(error)


def test_unexpected_construction_exception_is_controlled(monkeypatch, tmp_path: Path):
    class Summary:
        @property
        def total(self):
            raise LookupError(f"unexpected {SENTINEL}")

    monkeypatch.setattr(report_writer, "summarize_serialized_candidates", lambda *a, **k: Summary())

    with pytest.raises(ReportSerializationError) as info:
        report_writer.build_public_report(_results())
    error = info.value
    assert str(error) == "canonical report serialization failed: report construction (LookupError)"
    assert error.__cause__ is None and error.__suppress_context__
    assert SENTINEL not in _rendered(error)

    _assert_not_published(_results(), tmp_path, r"report construction \(LookupError\)$")


def test_interrupts_are_not_converted(monkeypatch):
    def interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(report_writer, "summarize_serialized_candidates", interrupt)

    with pytest.raises(KeyboardInterrupt):
        report_writer.build_public_report(_results())


# --- schema version -------------------------------------------------------------


@pytest.mark.parametrize("version", [None, "", "   ", 13])
def test_missing_or_invalid_schema_version_is_not_repaired(version, tmp_path: Path):
    results = _results()
    results.schema_version = version

    _assert_not_published(results, tmp_path, r"schema_version is missing or invalid$")


def test_schema_version_default_and_explicit_values_are_published(tmp_path: Path):
    base = _results()
    defaulted = ScanResults(meta=base.meta, candidates=base.candidates, findings=base.findings)
    explicit = base.model_copy(update={"schema_version": "1.2"})

    assert json.loads(serialize_public_report(defaulted))["schema_version"] == PUBLIC_RESULT_SCHEMA_VERSION
    assert json.loads(serialize_public_report(explicit))["schema_version"] == "1.2"


# --- output integrity -----------------------------------------------------------


def test_successful_replacement_writes_the_complete_document(tmp_path: Path):
    results = _results(llm=True)
    out = tmp_path / "findings.json"
    out.write_bytes(PREVIOUS_REPORT)

    write_public_report(results, out)

    assert out.read_text(encoding="utf-8") == _legacy_text(results)
    assert _leftovers(tmp_path) == []


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_existing_permission_bits_are_preserved(tmp_path: Path):
    out = tmp_path / "findings.json"
    out.write_bytes(PREVIOUS_REPORT)
    os.chmod(out, 0o640)

    write_public_report(_results(), out)

    assert stat.S_IMODE(out.stat().st_mode) == 0o640


@pytest.mark.skipif(not POSIX, reason="POSIX permission bits")
def test_new_destination_is_created_owner_only(tmp_path: Path):
    out = tmp_path / "findings.json"

    write_public_report(_results(), out)

    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def _make_symlink(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError) as exc:  # pragma: no cover - platform
        pytest.skip(f"symlinks unavailable: {exc}")


def test_symlink_destination_is_rejected(tmp_path: Path):
    target = tmp_path / "target.json"
    target.write_bytes(PREVIOUS_REPORT)
    link = tmp_path / "findings.json"
    _make_symlink(link, target)

    with pytest.raises(ReportPublicationError, match="symbolic link"):
        write_public_report(_results(), link)

    assert link.is_symlink() and os.readlink(link) == str(target)
    assert target.read_bytes() == PREVIOUS_REPORT
    assert _leftovers(tmp_path) == []


def test_dangling_symlink_destination_is_rejected(tmp_path: Path):
    target = tmp_path / "missing-target.json"
    link = tmp_path / "findings.json"
    _make_symlink(link, target)

    with pytest.raises(ReportPublicationError, match="symbolic link"):
        write_public_report(_results(), link)

    assert link.is_symlink()
    assert not target.exists()


@pytest.mark.skipif(not POSIX or IS_ROOT, reason="needs POSIX permissions as a non-root user")
def test_read_only_destination_is_rejected(tmp_path: Path):
    out = tmp_path / "findings.json"
    out.write_bytes(PREVIOUS_REPORT)
    os.chmod(out, 0o444)

    with pytest.raises(ReportPublicationError, match="not writable"):
        write_public_report(_results(), out)

    assert out.read_bytes() == PREVIOUS_REPORT
    assert _leftovers(tmp_path) == []


def test_directory_destination_is_rejected(tmp_path: Path):
    out = tmp_path / "findings.json"
    out.mkdir()

    with pytest.raises(ReportPublicationError, match="is a directory"):
        write_public_report(_results(), out)

    assert out.is_dir() and list(out.iterdir()) == []


def test_missing_destination_directory_fails(tmp_path: Path):
    out = tmp_path / "no_such_dir" / "findings.json"

    with pytest.raises(ReportPublicationError, match="directory does not exist"):
        write_public_report(_results(), out)

    assert not out.parent.exists()


def test_temporary_file_creation_failure(monkeypatch, tmp_path: Path):
    out = tmp_path / "findings.json"
    out.write_bytes(PREVIOUS_REPORT)

    def refuse(*args, **kwargs):
        raise PermissionError(13, f"denied {SENTINEL}")

    monkeypatch.setattr(report_writer.tempfile, "NamedTemporaryFile", refuse)

    with pytest.raises(ReportPublicationError, match=r"creating temporary file \(PermissionError\)") as info:
        write_public_report(_results(), out)

    assert SENTINEL not in _rendered(info.value)
    assert out.read_bytes() == PREVIOUS_REPORT


def _open_descriptors() -> int | None:
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:  # pragma: no cover - platform
        return None


@pytest.mark.parametrize("existing", [True, False])
def test_text_stream_failure_after_descriptor_creation_leaks_nothing(
    existing, monkeypatch, tmp_path: Path
):
    out = tmp_path / "findings.json"
    if existing:
        out.write_bytes(PREVIOUS_REPORT)
    created: list[int] = []
    real_open = os.open

    def recording_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        if Path(os.fsdecode(path)).parent == tmp_path:
            created.append(fd)
        return fd

    # The descriptor and the file exist before the text stream fails to open,
    # the same point at which os.fdopen() would fail.
    monkeypatch.setattr(report_writer, "_ENCODING", "synthetic-no-such-codec")
    monkeypatch.setattr(os, "open", recording_open)
    before = _open_descriptors()

    with pytest.raises(ReportPublicationError, match=r"creating temporary file \(LookupError\)$") as info:
        write_public_report(_results(), out)

    after = _open_descriptors()
    monkeypatch.undo()
    assert len(created) == 1
    for fd in created:
        with pytest.raises(OSError):
            os.fstat(fd)
    assert before == after
    assert (out.read_bytes() == PREVIOUS_REPORT) if existing else not out.exists()
    assert _leftovers(tmp_path) == []
    assert info.value.__cause__ is None and info.value.__suppress_context__
    assert "synthetic-no-such-codec" not in _rendered(info.value)


class _FailingHandle:
    """Wraps the real temporary-file handle and fails on write or on close."""

    def __init__(self, handle, fail_on: str):
        self._handle = handle
        self._fail_on = fail_on
        self.name = handle.name

    def __enter__(self):
        return self

    def write(self, text: str) -> int:
        if self._fail_on == "write":
            self._handle.write(text[: len(text) // 2])
            raise OSError(28, "No space left on device")
        return self._handle.write(text)

    def __exit__(self, *exc_info):
        self._handle.close()
        if self._fail_on == "close":
            raise OSError(5, "Input/output error")
        return False


@pytest.mark.parametrize("fail_on", ["write", "close"])
def test_temporary_write_or_close_failure(fail_on, monkeypatch, tmp_path: Path):
    out = tmp_path / "findings.json"
    out.write_bytes(PREVIOUS_REPORT)
    real = report_writer.tempfile.NamedTemporaryFile
    monkeypatch.setattr(
        report_writer.tempfile,
        "NamedTemporaryFile",
        lambda *a, **k: _FailingHandle(real(*a, **k), fail_on),
    )

    with pytest.raises(ReportPublicationError, match=r"writing temporary file \(OSError\)"):
        write_public_report(_results(), out)

    assert out.read_bytes() == PREVIOUS_REPORT
    assert _leftovers(tmp_path) == []


def test_permission_copy_failure_preserves_destination(monkeypatch, tmp_path: Path):
    out = tmp_path / "findings.json"
    out.write_bytes(PREVIOUS_REPORT)

    def refuse(*_args, **_kwargs):
        raise PermissionError(1, f"Operation not permitted {SENTINEL}")

    monkeypatch.setattr(report_writer.os, "chmod", refuse)

    with pytest.raises(ReportPublicationError, match=r"setting permissions \(PermissionError\)$") as info:
        write_public_report(_results(), out)

    assert out.read_bytes() == PREVIOUS_REPORT
    assert _leftovers(tmp_path) == []
    assert SENTINEL not in _rendered(info.value)


@pytest.mark.parametrize("existing", [True, False])
def test_replace_failure_preserves_destination(existing, monkeypatch, tmp_path: Path):
    out = tmp_path / "findings.json"
    if existing:
        out.write_bytes(PREVIOUS_REPORT)

    def locked(src, dst):
        raise PermissionError(13, "The process cannot access the file")

    monkeypatch.setattr(report_writer.os, "replace", locked)

    with pytest.raises(ReportPublicationError, match=r"replacing destination \(PermissionError\)"):
        write_public_report(_results(), out)

    assert (out.read_bytes() == PREVIOUS_REPORT) if existing else not out.exists()
    assert _leftovers(tmp_path) == []


def test_errors_do_not_display_the_original_exception(monkeypatch, tmp_path: Path):
    results = _results()
    _dump_patch(monkeypatch, CandidateEvidence, results.candidates[0], _raise_sensitive)

    with pytest.raises(ReportSerializationError) as info:
        write_public_report(results, tmp_path / "findings.json")

    error = info.value
    assert error.__cause__ is None and error.__suppress_context__
    rendered = "".join(traceback.format_exception(type(error), error, error.__traceback__))
    assert SENTINEL not in rendered


def test_temporary_report_paths_and_batch_cleanup(tmp_path: Path):
    staged = tmp_path / brs.STAGED_FINDINGS_NAME
    staged.write_text("{", encoding="utf-8")
    leftover = tmp_path / f".{brs.STAGED_FINDINGS_NAME}.abc123.tmp"
    leftover.write_text("{", encoding="utf-8")
    unrelated = tmp_path / ".other.json.abc123.tmp"
    unrelated.write_text("{", encoding="utf-8")

    assert temporary_report_paths(staged) == [leftover]
    brs.discard_staged_findings(tmp_path)

    assert not staged.exists() and not leftover.exists()
    assert unrelated.exists()


# --- CLI -------------------------------------------------------------------------


def test_cli_publication_failure_exits_nonzero_and_keeps_previous_report(
    monkeypatch, tmp_path: Path
):
    src = tmp_path / "src"
    src.mkdir()
    (src / "t.c").write_text(SOURCE, encoding="utf-8")
    out = tmp_path / "findings.json"
    out.write_bytes(PREVIOUS_REPORT)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(report_writer, "_finding_row", _raise_sensitive)

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--root", str(src),
            "--rules", str(RULES),
            "--env-config", str(CI_ENV_CONFIG),
            "--llm", "none",
            "--out", str(out),
        ],
    )

    assert result.exit_code == 1
    assert "Results saved to" not in result.output
    assert "canonical report serialization failed: findings[0] (ValueError)" in result.output
    assert SENTINEL not in result.output
    assert out.read_bytes() == PREVIOUS_REPORT
    assert _leftovers(tmp_path) == []


# --- batch -----------------------------------------------------------------------


def _batch_job(repo: Path, per_repo: Path) -> brs.RepoScanJob:
    per_repo.mkdir(parents=True)
    return brs.RepoScanJob(
        repo_key=per_repo.name,
        repo_root=str(repo),
        rules_path=str(RULES),
        per_repo_dir=str(per_repo),
        env_config_path=str(CI_ENV_CONFIG),
        include_patterns=list(DEFAULT_INCLUDE_PATTERNS),
        exclude_patterns=list(DEFAULT_EXCLUDE_PATTERNS),
        include_no_findings=False,
        min_risk="medium",
        llm="none",
        model="none",
        detect_y2106=False,
        confidence_floor=0.85,
        max_file_size=None,
        request_timeout_sec=30,
        log_level="ERROR",
    )


def test_batch_child_reports_serialization_failure_without_publishing(
    monkeypatch, tmp_path: Path
):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "t.c").write_text(SOURCE, encoding="utf-8")
    per_repo = tmp_path / "per_repo"
    job = _batch_job(repo, per_repo)
    result_path = tmp_path / "result.json"
    monkeypatch.setattr(report_writer, "_finding_row", _raise_sensitive)

    brs.repo_scan_child(brs.asdict(job), str(result_path))

    payload = json.loads(result_path.read_text(encoding="utf-8"))
    assert payload["ok"] is False
    assert payload["error_type"] == "ReportSerializationError"
    assert payload["error_message"] == (
        "canonical report serialization failed: findings[0] (ValueError)"
    )
    assert SENTINEL not in json.dumps(payload)
    assert not (per_repo / "findings.json").exists()
    assert not (per_repo / brs.STAGED_FINDINGS_NAME).exists()
    assert _leftovers(per_repo) == []


def _stub_git(monkeypatch, sample: Path) -> None:
    def fake_prepare(identity, repo_url: str) -> None:
        identity.cache_path.mkdir(parents=True, exist_ok=True)
        shutil.copytree(sample, identity.cache_path, dirs_exist_ok=True)

    monkeypatch.setattr(bsr, "_prepare_repo", fake_prepare)
    monkeypatch.setattr(bsr, "_resolve_ref", lambda repo, ref: ("master", "a" * 40, "master"))
    monkeypatch.setattr(bsr, "_checkout_clean", lambda repo, ref, sha: None)


def _run_batch(tmp_path: Path, monkeypatch, *, repos: int, cli_args: list[str] | None = None):
    sample = tmp_path / "sample_src"
    sample.mkdir(exist_ok=True)
    (sample / "t.c").write_text(SOURCE, encoding="utf-8")
    _stub_git(monkeypatch, sample)
    repos_file = tmp_path / "repos.jsonl"
    repos_file.write_text(
        "".join(
            json.dumps({"repo_url": f"https://example.com/local/sample{i}.git"}) + "\n"
            for i in range(repos)
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "batch_out"
    code = bsr.main(
        [
            "--repos-file", str(repos_file),
            "--out-dir", str(out_dir),
            "--cache-dir", str(tmp_path / "cache"),
            "--log-level", "error",
            *(cli_args or []),
        ]
    )
    (run_dir,) = [p for p in out_dir.iterdir() if p.is_dir() and not p.is_symlink()]
    return code, run_dir


def _fail_first_publication(marker: Path):
    """Fail canonical serialization in the first child only (marker on disk)."""
    real = report_writer._finding_row

    def finding_row(finding):
        if not marker.exists():
            marker.write_text("failed once", encoding="utf-8")
            _raise_sensitive()
        return real(finding)

    return finding_row


@pytest.mark.skipif(not HAS_FORK, reason="the injected fault reaches the child by fork")
def test_batch_maps_serialization_failure_to_scan_failed_and_continues(
    monkeypatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
):
    monkeypatch.setattr(
        report_writer, "_finding_row", _fail_first_publication(tmp_path / "marker")
    )

    with caplog.at_level("DEBUG", logger="tacs.batch_scan_repos"):
        code, run_dir = _run_batch(tmp_path, monkeypatch, repos=2)

    assert code == 1
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    assert (summary["counts"]["failed"], summary["counts"]["success"]) == (1, 1)
    failed = [r for r in summary["results"] if r["status"] == "failed"]
    assert failed[0]["error_code"] == "SCAN_FAILED"
    assert "canonical report serialization failed: findings[0] (ValueError)" in (
        failed[0]["error_message"]
    )
    repo_dirs = {p.name: p for p in (run_dir / "repos").iterdir()}
    failed_dir = repo_dirs[failed[0]["repo_key"]]
    assert not (failed_dir / "findings.json").exists()
    assert not (failed_dir / brs.STAGED_FINDINGS_NAME).exists()
    assert _leftovers(failed_dir) == []
    status = json.loads((failed_dir / "status.json").read_text(encoding="utf-8"))
    assert (status["status"], status["error_code"]) == ("failed", "SCAN_FAILED")

    tracebacks = [r.getMessage() for r in caplog.records if "Traceback" in r.getMessage()]
    assert tracebacks, "expected the child traceback at DEBUG"
    everything = "\n".join(r.getMessage() for r in caplog.records)
    assert SENTINEL not in everything
    for path in run_dir.rglob("*.json"):
        assert SENTINEL not in path.read_text(encoding="utf-8"), path


@pytest.mark.skipif(not HAS_FORK, reason="the injected fault reaches the child by fork")
def test_batch_fail_fast_stops_after_serialization_failure(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(report_writer, "_finding_row", _raise_sensitive)

    code, run_dir = _run_batch(tmp_path, monkeypatch, repos=3, cli_args=["--fail-fast"])

    assert code == 1
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["counts"]["processed"] == 1
    assert summary["counts"]["failed"] == 1
