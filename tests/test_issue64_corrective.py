# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Phase C adversarial and publication regressions for Issue #64."""

from __future__ import annotations

import json
from pathlib import Path

from tacs.core.function_schemas import FunctionAnalysis, Y2038Summary
from tacs.core.local_narrowing_scanner import LocalNarrowingScanner
from tacs.core.pipeline import ScanningPipeline
from tacs.core.schema import AssessmentExecutionStatus, TimeIssueType
from tacs.core.time_semantics import (
    analyze_function_semantics,
    apply_consistency_checks,
    established_named_limits,
    prompt_facts,
)

ILP32_64 = {
    "hardware_model": "ILP32",
    "time_t_size_bits": 64,
    "time_t_signed": "signed",
}
SCANNER = Path("src/tacs/python/y2038scan_fast_json_group.py")
RULES = Path("src/tacs/rules/y2038_sample_rules.json")
ENV64 = Path("tests/patterns/env_configs/ilp32_signed_64bit.json")


def _analysis(line: int, **kwargs) -> FunctionAnalysis:
    payload = {
        "function_id": "t.c@f:1-40",
        "y2038_summary": Y2038Summary.YES,
        "y2106_summary": Y2038Summary.YES,
        "issue_type": TimeIssueType.BOTH,
        "confidence": 0.9,
        "issues": [{"type": "both", "line": line, "description": "historical both"}],
        "needs_more_context": False,
        "needs": [],
    }
    payload.update(kwargs)
    return FunctionAnalysis(**payload)


def _duration_prefix(count: int) -> str:
    lines = ["uint32_t f(const struct timespec *req) {", "    nanosleep(req, 0);"]
    for index in range(count):
        lines.append(f"    uint32_t d{index} = (uint32_t)req->tv_sec;")
    return "\n".join(lines)


def test_prompt_bound_does_not_hide_later_named_narrowing() -> None:
    body = (
        _duration_prefix(8)
        + "\n    int32_t stored = (int32_t)time(NULL);\n    return stored;\n}\n"
    )
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    assert len(evidence) > 8
    assert len(prompt_facts(evidence)) == 8
    assert any(item.producer == "time()" and item.dest_signedness == "signed" for item in evidence)
    named_line = next(item.line for item in evidence if item.producer == "time()")
    corrected = apply_consistency_checks(
        _analysis(named_line, y2106_summary=Y2038Summary.NO, issue_type=TimeIssueType.Y2038),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2038_summary == Y2038Summary.YES


def test_eight_non_epoch_operations_do_not_hide_unsigned_unix_narrowing() -> None:
    body = (
        _duration_prefix(8)
        + "\n    uint32_t stored = (uint32_t)time(NULL);\n    return stored;\n}\n"
    )
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["y2106"] is True
    named_line = next(item.line for item in evidence if item.producer == "time()")
    corrected = apply_consistency_checks(
        _analysis(named_line),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2106_summary == Y2038Summary.YES
    assert corrected.y2038_summary == Y2038Summary.YES


def test_more_than_eight_mixed_operations_keep_named_concerns() -> None:
    body = (
        _duration_prefix(9)
        + "\n    int32_t signed_store = (int32_t)time(NULL);\n"
        + "    uint32_t unsigned_store = (uint32_t)time(NULL);\n"
        + "    return signed_store + unsigned_store;\n}\n"
    )
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["y2038"] is True
    assert limits["y2106"] is True
    corrected = apply_consistency_checks(
        _analysis(evidence[0].line),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2038_summary == Y2038Summary.YES
    assert corrected.y2106_summary == Y2038Summary.YES


def test_same_line_conversions_are_recorded_separately() -> None:
    body = (
        "void f(void) {\n"
        "    int32_t a = (int32_t)time(NULL); uint32_t b = (uint32_t)time(NULL);\n"
        "}\n"
    )
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    signs = {item.dest_signedness for item in evidence if item.producer == "time()"}
    assert signs == {"signed", "unsigned"}


def test_model_named_concern_not_rediscovered_is_preserved() -> None:
    body = "int helper(void) {\n    return external_time_source();\n}\n"
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    corrected = apply_consistency_checks(
        _analysis(2, y2106_summary=Y2038Summary.NO, issue_type=TimeIssueType.Y2038),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2038_summary == Y2038Summary.YES


def test_named_assertion_on_a_different_line_is_not_suppressed() -> None:
    body = """
uint32_t f(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)req->tv_sec;
}
"""
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    corrected = apply_consistency_checks(
        _analysis(99),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2038_summary == Y2038Summary.YES
    assert corrected.issues[0]["line"] == 99


def test_both_named_rollover_classes_remain() -> None:
    body = """
void both(void) {
    int32_t signed_store = (int32_t)time(NULL);
    uint32_t unsigned_store = (uint32_t)time(NULL);
}
"""
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["y2038"] is True and limits["y2106"] is True


def test_producer_order_reassignment_and_object_identity() -> None:
    early = """
uint32_t f(void) {
    struct timespec ts;
    uint32_t early = (uint32_t)ts.tv_sec;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return early;
}
"""
    early_ev = analyze_function_semantics(early, start_line=1, environment_config=ILP32_64)
    assert early_ev and early_ev[0].semantics == "unknown"

    ticks = """
uint64_t widen(void) {
    uint32_t ticks = GetTickCount();
    ticks = other();
    return (uint64_t)ticks;
}
"""
    tick_ev = analyze_function_semantics(ticks, start_line=1, environment_config=ILP32_64)
    assert not any(
        item.semantics == "monotonic_counter" and item.dest_width == 64 for item in tick_ev
    )

    unrelated = """
uint32_t f(struct timespec *ts, uint64_t other) {
    clock_gettime(CLOCK_REALTIME, ts);
    return (uint32_t)other + ts->tv_sec;
}
"""
    cast_ev = analyze_function_semantics(
        unrelated, start_line=1, environment_config=ILP32_64
    )
    assert not any(item.semantics == "unix_epoch" for item in cast_ev)


def test_clock_nanosleep_and_timer_objects_are_distinguished() -> None:
    relative = """
int f(const struct timespec *req) {
    clock_nanosleep(CLOCK_MONOTONIC, 0, req, 0);
    return (uint32_t)req->tv_sec;
}
"""
    absolute = """
int f(clockid_t clk, const struct timespec *req) {
    clock_nanosleep(clk, TIMER_ABSTIME, req, 0);
    return (uint32_t)req->tv_sec;
}
"""
    timer = """
void f(timer_t t, struct timespec *unrelated) {
    struct itimerspec its;
    its.it_value.tv_sec = 1;
    timer_settime(t, 0, &its, 0);
    sink((uint32_t)unrelated->tv_sec);
}
"""
    assert analyze_function_semantics(
        relative, start_line=1, environment_config=ILP32_64
    )[0].semantics == "relative_duration"
    assert analyze_function_semantics(
        absolute, start_line=1, environment_config=ILP32_64
    )[0].semantics == "unknown"
    assert analyze_function_semantics(
        timer, start_line=1, environment_config=ILP32_64
    )[0].semantics == "unknown"


def test_unix_milliseconds_are_not_unix_seconds() -> None:
    body = """
uint32_t f(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint32_t)(ts.tv_sec * 1000);
}
"""
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    assert evidence and evidence[0].unit == "milliseconds"
    assert "Unix seconds" not in evidence[0].review_concern or "not the" in evidence[0].review_concern
    assert "4294967295 ms" in evidence[0].review_concern
    assert "4294967296 ms" in evidence[0].review_concern
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["y2106"] is False
    assert limits["y2038"] is False


def test_guard_adversarial_cases_stay_unguarded() -> None:
    source = """
int32_t uint_bound(time_t value) {
    if (value < INT32_MIN || value > UINT32_MAX) return -1;
    return (int32_t)value;
}
int32_t wrong_dir(time_t value) {
    if (value > INT32_MIN || value < INT32_MAX) return -1;
    return (int32_t)value;
}
int32_t no_reject(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) {
        log_it();
    }
    return (int32_t)value;
}
int32_t increment(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) return -1;
    value++;
    return (int32_t)value;
}
int16_t narrow(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) return -1;
    return (int16_t)value;
}
int32_t nested(time_t value, int flag) {
    if (flag) {
        if (value < INT32_MIN || value > INT32_MAX) return -1;
    }
    return (int32_t)value;
}
"""
    matches = LocalNarrowingScanner(environment_config=ILP32_64).scan_source(source, "g.c")
    stored = [match for match in matches if "cast_from_time" in match.symbol]
    assert stored
    assert all(match.guarded is False for match in stored)


def test_consistency_preserves_unrelated_issue_records() -> None:
    body = "uint32_t f(void) {\n    return (uint32_t)time(NULL);\n}\n"
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    analysis = _analysis(
        2,
        issues=[
            {"type": "both", "line": 2, "description": "unsigned unix store"},
            {"type": "note", "line": 2, "description": "provider note kept"},
        ],
    )
    corrected = apply_consistency_checks(
        analysis, evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert corrected.y2038_summary == Y2038Summary.YES
    assert corrected.y2106_summary == Y2038Summary.YES
    assert len(corrected.issues) == 2
    assert corrected.issues[0]["description"] == "unsigned unix store"
    assert corrected.issues[1]["description"] == "provider note kept"
    assert corrected.confidence == 0.9


def test_analysis_error_and_disabled_y2106_stay_intact() -> None:
    body = "uint32_t f(void) {\n    return (uint32_t)time(NULL);\n}\n"
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    errored = apply_consistency_checks(
        _analysis(2, execution_status=AssessmentExecutionStatus.ANALYSIS_ERROR),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert errored.execution_status == AssessmentExecutionStatus.ANALYSIS_ERROR
    assert errored.y2038_summary == Y2038Summary.YES


class _StubClient:
    def __init__(self, verdicts):
        self.verdicts = verdicts
        self.detect_y2106 = True
        self.llm_type = "stub"
        self.model = "stub"

    def _analysis(self, function_batch):
        out = []
        for function in function_batch.functions:
            spec = self.verdicts.get(function.symbol, ("abstain", "abstain", "abstain"))
            y2038, y2106, issue_type = spec
            evidence_lines = {
                item.get("line")
                for item in (function.context_additions or {}).get("semantic_evidence") or []
                if isinstance(item, dict)
            }
            line = next(
                (
                    candidate_line
                    for candidate_line in (function.candidate_lines or [])
                    if candidate_line in evidence_lines
                ),
                function.candidate_lines[0] if function.candidate_lines else function.start_line,
            )
            out.append(
                FunctionAnalysis(
                    function_id=function.function_id,
                    y2038_summary=Y2038Summary(y2038),
                    y2106_summary=Y2038Summary(y2106) if self.detect_y2106 else None,
                    issue_type=TimeIssueType(issue_type) if self.detect_y2106 else None,
                    confidence=0.91,
                    issues=[
                        {
                            "type": issue_type,
                            "line": line,
                            "description": f"mocked {function.symbol}",
                        }
                    ],
                    needs_more_context=False,
                    needs=[],
                )
            )
        return out

    def analyze_functions_pass_f1(self, function_batch):
        return self._analysis(function_batch)

    def analyze_functions_pass_f2(self, function_batch, iteration):
        return self._analysis(function_batch)

    def analyze_functions_pass_f3(self, function_batch):
        return self._analysis(function_batch)

    def _build_pass_f1_prompt(self, function_batch):
        from tacs.core.llm_client import LLMPromptParts

        return LLMPromptParts(system="stub", user="stub")

    def _build_pass_f2_prompt(self, function_batch, iteration):
        from tacs.core.llm_client import LLMPromptParts

        return LLMPromptParts(system="stub", user="stub")

    def _build_pass_f3_prompt(self, function_batch):
        from tacs.core.llm_client import LLMPromptParts

        return LLMPromptParts(system="stub", user="stub")


def _scan_mocked(
    tmp_path: Path,
    source: str,
    verdicts: dict,
    *,
    y2106: bool = True,
    include_no: bool = False,
    persist_provider: bool = False,
):
    root = tmp_path / "src"
    root.mkdir(parents=True)
    (root / "case.c").write_text(source, encoding="utf-8")
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(ENV64),
        detect_y2106=y2106,
        include_no_findings=include_no,
        enable_llm_logging=persist_provider,
        allow_raw_code_logging=persist_provider,
    )
    stub = _StubClient(verdicts)
    stub.detect_y2106 = y2106
    pipeline.function_llm_client = stub
    pipeline.llm_type = "stub"
    return pipeline.scan(
        root_path=str(root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(tmp_path / "session"),
    )


def test_mocked_pipeline_publication_cases(tmp_path: Path) -> None:
    source = """
#include <stdint.h>
#include <time.h>
uint32_t unsigned_unix(void) {
    return (uint32_t)time(NULL);
}
uint32_t duration_ms(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)req->tv_sec;
}
uint32_t unknown_stamp(const struct timespec *ts) {
    return (uint32_t)ts->tv_sec;
}
int benign(void) {
    return 1;
}
"""
    results = _scan_mocked(
        tmp_path,
        source,
        {
            "unsigned_unix": ("no", "yes", "y2106"),
            "duration_ms": ("no", "no", "none"),
            "unknown_stamp": ("abstain", "abstain", "abstain"),
        },
    )
    by_symbol = {}
    for assessment in results.assessments:
        by_symbol[assessment.function_id] = assessment
    unsigned_finding = next(
        item for item in results.findings if item.function_id and "unsigned_unix" in item.function_id
    )
    duration_finding = next(
        item for item in results.findings if item.function_id and "duration_ms" in item.function_id
    )
    unknown_finding = next(
        item for item in results.findings if item.function_id and "unknown_stamp" in item.function_id
    )
    unsigned = next(item for item in results.assessments if "unsigned_unix" in item.function_id)
    duration = next(item for item in results.assessments if "duration_ms" in item.function_id)
    unknown = next(item for item in results.assessments if "unknown_stamp" in item.function_id)
    assert unsigned_finding.y2038_issue.value == "no"
    assert unsigned_finding.y2106_issue.value == "yes"
    assert unsigned.verdict.value == "yes"
    assert unsigned.confidence == 0.91
    assert duration_finding.y2038_issue.value == "no"
    assert duration_finding.y2106_issue.value == "no"
    assert duration.verdict.value == "no"
    assert "not a Unix-epoch rollover" in (duration.reason or "")
    assert "not a Unix-epoch rollover" in (duration_finding.reason or "")
    assert unsigned_finding.issue_type.value == "y2106"
    assert unsigned_finding.symbol == "y2106"
    assert unsigned_finding.issues[0]["type"] == "y2106"
    assert unknown.verdict.value == "abstain"
    assert unknown_finding.y2038_issue.value == "abstain"
    assert all(item.verdict.value != "yes" or "duration_ms" not in item.function_id for item in results.assessments)

    retained = [finding for finding in results.findings if finding.function_id and "duration_ms" in finding.function_id]
    assert retained
    assert retained[0].y2038_issue.value == "no"
    assert "not a confirmed defect" in (retained[0].reason or "")
    assert retained[0].issue_type.value == "none"

    out = tmp_path / "findings.json"
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(ENV64),
    )
    pipeline.save_results(results, str(out))
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.3"
    assert payload["meta"]["assessment_summary"]["total"] == len(results.assessments)

    from report_renderer.core import load_scan_document, normalize_findings
    from report_renderer.renderers import render_html, render_text
    from report_renderer.sarif.publish import write_sarif_document
    from tacs.core.schema import ScanResults

    doc = load_scan_document(out)
    norm = normalize_findings(doc.findings, strict=False)
    text = render_text(norm.findings)
    html = render_html(norm.findings, title="issue64", group_by="file")
    sarif_path = tmp_path / "findings.sarif"
    write_sarif_document(ScanResults.model_validate(payload), sarif_path)
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert "duration_ms" in text or "duration" in text.lower() or retained[0].reason in text
    assert "Time Safe" not in text
    assert "Time Safe" not in html
    assert sarif["runs"][0]["results"]
    candidate_ids = {item["candidate_id"] for item in payload["candidates"]}
    sarif_ids = {
        result.get("properties", {}).get("candidate_id")
        or result.get("partialFingerprints", {}).get("candidate_id")
        for result in sarif["runs"][0]["results"]
    }
    assert candidate_ids
    assert len(sarif["runs"][0]["results"]) == len(payload["candidates"])


def test_include_no_findings_and_y2106_disabled(tmp_path: Path) -> None:
    source = """
#include <stdint.h>
#include <time.h>
uint32_t duration_ms(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)req->tv_sec;
}
uint32_t benign_no(time_t value) {
    if (value < 0 || (uint64_t)value > UINT32_MAX) {
        return 0;
    }
    return (uint32_t)value;
}
"""
    defaulted = _scan_mocked(
        tmp_path / "default",
        source,
        {"duration_ms": ("no", "no", "none"), "benign_no": ("no", "no", "none")},
    )
    included = _scan_mocked(
        tmp_path / "include",
        source,
        {"duration_ms": ("no", "no", "none"), "benign_no": ("no", "no", "none")},
        include_no=True,
    )
    disabled = _scan_mocked(
        tmp_path / "disabled",
        source,
        {"duration_ms": ("no", "no", "none")},
        y2106=False,
    )
    default_ids = {finding.function_id for finding in defaulted.findings}
    include_ids = {finding.function_id for finding in included.findings}
    assert any(fid and "duration_ms" in fid for fid in default_ids)
    assert not any(fid and "benign_no" in fid for fid in default_ids)
    assert any(fid and "benign_no" in fid for fid in include_ids)
    assert defaulted.meta.assessment_summary.total == len(defaulted.assessments)
    assert included.meta.assessment_summary.findings == len(included.findings)
    assert all(
        finding.y2106_issue is None
        for finding in disabled.findings
        if finding.function_id and "duration_ms" in finding.function_id
    )


def test_pipeline_reuse_clears_retention_state(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    source = """
#include <stdint.h>
uint32_t duration_ms(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)req->tv_sec;
}
"""
    pipeline_results = _scan_mocked(
        first,
        source,
        {"duration_ms": ("no", "no", "none")},
    )
    assert pipeline_results.findings
    clean = """
#include <stdint.h>
uint32_t benign_no(time_t value) {
    if (value < 0 || (uint64_t)value > UINT32_MAX) {
        return 0;
    }
    return (uint32_t)value;
}
"""
    root = second / "src"
    root.mkdir(parents=True)
    (root / "case.c").write_text(clean, encoding="utf-8")
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(ENV64),
        include_no_findings=False,
        enable_llm_logging=False,
    )
    stub = _StubClient({"benign_no": ("no", "no", "none")})
    pipeline.function_llm_client = stub
    pipeline.llm_type = "stub"
    pipeline._non_epoch_review_function_ids.add("stale")
    first_reuse = pipeline.scan(
        root_path=str(root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(second / "session1"),
    )
    assert "stale" not in pipeline._non_epoch_review_function_ids
    assert all(
        not (finding.function_id and "benign_no" in finding.function_id)
        for finding in first_reuse.findings
    )
    # Reusing the same pipeline on a later non-epoch scan must recompute retention.
    later = tmp_path / "later"
    later_root = later / "src"
    later_root.mkdir(parents=True)
    (later_root / "case.c").write_text(source, encoding="utf-8")
    stub.verdicts = {"duration_ms": ("no", "no", "none")}
    second_reuse = pipeline.scan(
        root_path=str(later_root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(later / "session"),
    )
    assert any(
        finding.function_id and "duration_ms" in finding.function_id
        for finding in second_reuse.findings
    )


def test_conditional_gettickcount_sample_remains_a_review_candidate() -> None:
    source = """
uint64_t widen(int use64) {
    if (use64) {
        return 1;
    } else {
        DWORD ticks = GetTickCount();
        return ticks;
    }
}
"""
    evidence = analyze_function_semantics(source, start_line=1, environment_config=ILP32_64)
    assert any(item.producer == "GetTickCount" and item.semantics == "unknown" for item in evidence)
    candidates = __import__(
        "tacs.core.time_semantics", fromlist=["scan_additional_candidates"]
    ).scan_additional_candidates(source, "ticks.c", environment_config=ILP32_64)
    assert any(item["line"] == 6 for item in candidates)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["only_non_epoch"] is False


def test_following_conversion_is_not_attributed_to_producer_line() -> None:
    body = """
static uint32_t get_timestamp_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
        return (uint32_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
    return 0;
}
"""
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    assert evidence
    assert all("tv_sec" in item.operation or item.line != 4 for item in evidence)
    assert any(item.line == 5 for item in evidence)
    candidates = __import__(
        "tacs.core.time_semantics", fromlist=["scan_additional_candidates"]
    ).scan_additional_candidates(body, "log.c", environment_config=ILP32_64)
    assert all(item["line"] != 4 for item in candidates)


def test_runtime_conditional_and_shadowed_producers_stay_unknown() -> None:
    runtime = """
uint32_t f(int ok) {
    struct timespec ts;
    if (ok) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
    }
    return (uint32_t)ts.tv_sec;
}
"""
    shadowed = """
uint32_t f(void) {
    time_t (*time)(time_t *) = custom_time;
    return (uint32_t)time(NULL);
}
"""
    flags = """
int f(clockid_t clk, int flags, const struct timespec *req) {
    clock_nanosleep(clk, flags, req, 0);
    return (uint32_t)req->tv_sec;
}
"""
    field = """
uint32_t f(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec = other();
    return (uint32_t)ts.tv_sec;
}
"""
    assert analyze_function_semantics(runtime, start_line=1, environment_config=ILP32_64)[0].semantics == "unknown"
    shadowed_ev = analyze_function_semantics(shadowed, start_line=1, environment_config=ILP32_64)
    assert shadowed_ev and shadowed_ev[0].semantics == "unknown"
    assert analyze_function_semantics(flags, start_line=1, environment_config=ILP32_64)[0].semantics == "unknown"
    field_ev = analyze_function_semantics(field, start_line=1, environment_config=ILP32_64)
    assert field_ev and field_ev[0].semantics == "unknown"
    corrected = apply_consistency_checks(
        _analysis(field_ev[0].line),
        field_ev,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2038_summary == Y2038Summary.YES
    assert corrected.y2106_summary == Y2038Summary.YES


def test_named_limits_require_unix_seconds_not_width_alone() -> None:
    cases = {
        "unix_s_signed": (
            "int32_t f(void) { return (int32_t)time(NULL); }",
            True,
            False,
        ),
        "unix_s_unsigned": (
            "uint32_t f(void) { return (uint32_t)time(NULL); }",
            False,
            True,
        ),
        "unix_ms_unsigned": (
            """
uint32_t f(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint32_t)(ts.tv_sec * 1000);
}
""",
            False,
            False,
        ),
        "unix_ms_signed": (
            """
int32_t f(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int32_t)(ts.tv_sec * 1000);
}
""",
            False,
            False,
        ),
        "relative_ms": (
            """
uint32_t f(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)(req->tv_sec * 1000);
}
""",
            False,
            False,
        ),
        "monotonic_ms": (
            """
uint32_t f(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000);
}
""",
            False,
            False,
        ),
        "unknown_scale": (
            "uint32_t f(void) { return (uint32_t)(time(NULL) * scale); }",
            False,
            False,
        ),
        "intermediate": (
            "int32_t f(void) { return (int32_t)(uint32_t)time(NULL); }",
            True,
            False,
        ),
    }
    for name, (body, y2038, y2106) in cases.items():
        evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
        limits = established_named_limits(
            evidence, detect_y2106=True, environment_config=ILP32_64
        )
        assert limits["y2038"] is y2038, name
        assert limits["y2106"] is y2106, name
        if "ms" in name:
            assert evidence and "Unix seconds" not in evidence[0].review_concern.replace(
                "not the unsigned 32-bit Unix-seconds", ""
            ).replace("not the signed 32-bit Unix-seconds", "")
    arith = analyze_function_semantics(
        "int32_t f(time_t value) { return (int32_t)(value + 5); }",
        start_line=1,
        environment_config=ILP32_64,
    )
    arith_limits = established_named_limits(
        arith, detect_y2106=True, environment_config=ILP32_64
    )
    assert arith_limits["y2038"] is False
    assert arith_limits["y2106"] is False
    upstream = analyze_function_semantics(
        "uint32_t f(void) { return (uint32_t)time(NULL); }",
        start_line=1,
        environment_config={
            "hardware_model": "ILP32",
            "time_t_size_bits": 32,
            "time_t_signed": "signed",
        },
    )
    assert established_named_limits(
        upstream, detect_y2106=True, environment_config={
            "hardware_model": "ILP32",
            "time_t_size_bits": 32,
            "time_t_signed": "signed",
        },
    )["y2038"] is True


def test_guard_valid_and_destination_specific_cases() -> None:
    source = """
int32_t signed_ok(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) return -1;
    return (int32_t)value;
}
uint32_t unsigned_ok(time_t value) {
    if (value < 0 || (uint64_t)value > UINT32_MAX) return 0;
    return (uint32_t)value;
}
int32_t unrelated_return(time_t value) {
    if (value > 0) {
        log_it();
    }
    return -1;
    return (int32_t)value;
}
void both_dest(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) return;
    int32_t a = (int32_t)value;
    uint32_t b = (uint32_t)value;
}
int32_t compound(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) return -1;
    value += 1;
    return (int32_t)value;
}
int32_t decrement(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) return -1;
    value--;
    return (int32_t)value;
}
"""
    matches = LocalNarrowingScanner(environment_config=ILP32_64).scan_source(source, "g.c")
    by_symbol_line = {(match.symbol, match.line_number): match for match in matches}
    signed_ok = next(match for match in matches if match.line_number == 4)
    unsigned_ok = next(match for match in matches if match.line_number == 8)
    assert signed_ok.guarded is True
    assert unsigned_ok.guarded is True
    stored = [match for match in matches if "cast_from_time" in match.symbol]
    unrelated = next(match for match in stored if match.line_number == 15)
    assert unrelated.guarded is False
    signed_dest = next(match for match in stored if match.line_number == 19)
    unsigned_dest = next(match for match in stored if match.line_number == 20)
    assert signed_dest.guarded is True
    assert unsigned_dest.guarded is False
    assert next(match for match in stored if match.line_number == 25).guarded is False
    assert next(match for match in stored if match.line_number == 30).guarded is False
    assert by_symbol_line


def test_consistency_combinations_and_function_id_association() -> None:
    unix = analyze_function_semantics(
        "uint32_t f(void) { return (uint32_t)time(NULL); }",
        start_line=1,
        environment_config=ILP32_64,
    )
    duration = analyze_function_semantics(
        """
uint32_t f(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)req->tv_sec;
}
""",
        start_line=1,
        environment_config=ILP32_64,
    )
    unknown = analyze_function_semantics(
        "uint32_t f(const struct timespec *ts) { return (uint32_t)ts->tv_sec; }",
        start_line=1,
        environment_config=ILP32_64,
    )
    line = unix[0].line
    no_yes = apply_consistency_checks(
        _analysis(line, y2038_summary=Y2038Summary.NO, y2106_summary=Y2038Summary.YES, issue_type=TimeIssueType.Y2106),
        unix,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert no_yes.y2038_summary == Y2038Summary.NO
    assert no_yes.y2106_summary == Y2038Summary.YES
    abstain = apply_consistency_checks(
        _analysis(unknown[0].line, y2038_summary=Y2038Summary.ABSTAIN, y2106_summary=Y2038Summary.ABSTAIN, issue_type=TimeIssueType.ABSTAIN),
        unknown,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert abstain.y2038_summary == Y2038Summary.ABSTAIN
    disabled = apply_consistency_checks(
        _analysis(duration[0].line, y2106_summary=None, issue_type=None),
        duration,
        detect_y2106=False,
        environment_config=ILP32_64,
    )
    assert disabled.y2038_summary == Y2038Summary.YES
    assert disabled.y2106_summary is None
    already_no = apply_consistency_checks(
        _analysis(
            duration[0].line,
            y2038_summary=Y2038Summary.NO,
            y2106_summary=Y2038Summary.NO,
            issue_type=TimeIssueType.NONE,
            issues=[{"type": "none", "line": duration[0].line, "description": "provider no"}],
        ),
        duration,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert already_no.issues[0]["line"] == duration[0].line
    assert "not a Unix-epoch rollover" in already_no.issues[0]["description"]
    assert any(issue["description"] == "provider no" for issue in already_no.issues)
    assert already_no.confidence == 0.9


def test_mocked_pipeline_keeps_provider_response_and_mixed_concerns(tmp_path: Path) -> None:
    source = """
#include <stdint.h>
#include <time.h>
uint32_t mixed(const struct timespec *req) {
    nanosleep(req, 0);
    uint32_t ms = (uint32_t)req->tv_sec;
    return ms + (uint32_t)time(NULL);
}
uint32_t unsigned_unix(void) {
    return (uint32_t)time(NULL);
}
"""
    results = _scan_mocked(
        tmp_path,
        source,
        {
            "mixed": ("yes", "yes", "both"),
            "unsigned_unix": ("no", "yes", "y2106"),
        },
        persist_provider=True,
    )
    mixed = next(item for item in results.assessments if "mixed" in item.function_id)
    unsigned = next(item for item in results.findings if item.function_id and "unsigned_unix" in item.function_id)
    assert mixed.verdict.value == "yes"
    assert unsigned.y2106_issue.value == "yes"
    assert unsigned.y2038_issue.value == "no"
    assert unsigned.issue_type.value == "y2106"
    assert unsigned.symbol == "y2106"
    response_files = list((tmp_path / "session").rglob("*_output.json"))
    assert response_files
    joined = "\n".join(path.read_text(encoding="utf-8") for path in response_files)
    assert "mocked unsigned_unix" in joined
    assert '"y2038_summary": "no"' in joined
    assert unsigned.reason == "mocked unsigned_unix"
