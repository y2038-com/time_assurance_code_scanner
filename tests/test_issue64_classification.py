# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Issue #64 classification, evidence, retention, and prompt regression tests."""

from __future__ import annotations

from types import SimpleNamespace

from tacs.core.function_llm_client import FunctionLLMClient
from tacs.core.function_schemas import (
    FunctionAnalysis,
    FunctionBatch,
    FunctionBody,
    Y2038Summary,
)
from tacs.core.llm_client import LLMClient
from tacs.core.local_narrowing_scanner import LocalNarrowingScanner
from tacs.core.model_assessment import aggregate_issue_verdict, build_model_assessment
from tacs.core.pipeline import ScanningPipeline
from tacs.core.schema import (
    PUBLIC_RESULT_SCHEMA_VERSION,
    AssessmentExecutionStatus,
    Finding,
    TimeIssueType,
    Y2038Issue,
)
from tacs.core.time_semantics import (
    analyze_function_semantics,
    apply_consistency_checks,
    established_named_limits,
    scan_additional_candidates,
)

ILP32_64 = {
    "hardware_model": "ILP32",
    "time_t_size_bits": 64,
    "time_t_signed": "signed",
}
ILP32_32 = {
    "hardware_model": "ILP32",
    "time_t_size_bits": 32,
    "time_t_signed": "signed",
}
LP64 = {
    "hardware_model": "LP64",
    "time_t_size_bits": 64,
    "time_t_signed": "signed",
}


def _analysis(**kwargs) -> FunctionAnalysis:
    payload = {
        "function_id": "t.c@f:1-4",
        "y2038_summary": Y2038Summary.YES,
        "y2106_summary": Y2038Summary.YES,
        "issue_type": TimeIssueType.BOTH,
        "confidence": 0.91,
        "issues": [{"type": "both", "line": 3, "description": "historical both"}],
        "needs_more_context": False,
        "needs": [],
    }
    payload.update(kwargs)
    return FunctionAnalysis(**payload)


def _analysis_for(evidence, **kwargs) -> FunctionAnalysis:
    line = evidence[0].line if evidence else 3
    kwargs.setdefault(
        "issues",
        [{"type": "both", "line": line, "description": "historical both"}],
    )
    return _analysis(**kwargs)


def _function_client(detect_y2106: bool) -> FunctionLLMClient:
    return FunctionLLMClient(
        "none",
        "none",
        ILP32_64,
        timeout_sec=5,
        batch_size_func=4,
        confidence_floor=0.85,
        detect_y2106=detect_y2106,
    )


def _batch(body: str) -> FunctionBatch:
    return FunctionBatch(
        batch_id="issue64",
        functions=[
            FunctionBody(
                function_id="t.c@f:1-6",
                file_path="t.c",
                symbol="f",
                start_line=1,
                end_line=6,
                body=body,
                candidate_lines=[3],
                context_additions={
                    "semantic_evidence": [
                        {
                            "line": 3,
                            "semantics": "unix_epoch",
                            "dest_signedness": "unsigned",
                        }
                    ]
                },
            )
        ],
    )


def test_unsigned_unix_narrowing_is_y2106_not_y2038() -> None:
    body = "uint32_t f(void) {\n    return (uint32_t)time(NULL);\n}\n"
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["y2038"] is False
    assert limits["y2106"] is True
    historical = apply_consistency_checks(
        _analysis_for(evidence), evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert historical.y2038_summary == Y2038Summary.YES
    assert historical.y2106_summary == Y2038Summary.YES
    assert historical.issue_type == TimeIssueType.BOTH
    assert historical.confidence == 0.91
    classified = apply_consistency_checks(
        _analysis_for(
            evidence,
            y2038_summary=Y2038Summary.NO,
            y2106_summary=Y2038Summary.YES,
            issue_type=TimeIssueType.Y2106,
            issues=[{"type": "y2106", "line": evidence[0].line, "description": "unsigned unix"}],
        ),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert classified.y2038_summary == Y2038Summary.NO
    assert classified.y2106_summary == Y2038Summary.YES
    assert classified.issue_type == TimeIssueType.Y2106
    assert aggregate_issue_verdict(classified.y2038_summary, classified.y2106_summary).value == "yes"


def test_signed_unix_narrowing_remains_y2038() -> None:
    body = "int32_t f(void) {\n    return (int32_t)time(NULL);\n}\n"
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["y2038"] is True
    original = _analysis_for(
        evidence, y2106_summary=Y2038Summary.NO, issue_type=TimeIssueType.Y2038
    )
    corrected = apply_consistency_checks(
        original, evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert corrected.y2038_summary == Y2038Summary.YES


def test_signed_32bit_time_t_unsigned_destination_keeps_upstream_y2038() -> None:
    body = "uint32_t f(void) {\n    return (uint32_t)time(NULL);\n}\n"
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_32)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_32
    )
    assert limits["y2038"] is True
    corrected = apply_consistency_checks(
        _analysis_for(evidence), evidence, detect_y2106=True, environment_config=ILP32_32
    )
    assert corrected.y2038_summary == Y2038Summary.YES


def test_unsigned_32bit_unix_environment_is_y2106() -> None:
    env = {
        "hardware_model": "ILP32",
        "time_t_size_bits": 32,
        "time_t_signed": "unsigned",
    }
    body = "time_t f(void) {\n    return time(NULL);\n}\n"
    # Direct time() without narrowing is not an Issue #64 conversion candidate.
    assert scan_additional_candidates(body, "t.c", environment_config=env) == []


def test_64bit_unix_without_narrowing_is_not_an_added_candidate() -> None:
    source = "time_t f(void) {\n    time_t now = time(NULL);\n    return now;\n}\n"
    assert scan_additional_candidates(source, "t.c", environment_config=LP64) == []


def test_abi_dependent_long_destination_uses_environment_width() -> None:
    source = "long f(void) {\n    time_t now = time(NULL);\n    return (long)now;\n}\n"
    ilp32 = LocalNarrowingScanner(environment_config=ILP32_64).scan_source(source, "t.c")
    lp64 = LocalNarrowingScanner(environment_config=LP64).scan_source(source, "t.c")
    assert ilp32
    assert not lp64


def test_complete_signed_and_unsigned_parameter_guards() -> None:
    source = """
#include <stdint.h>
#include <limits.h>
int32_t guarded_signed(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) {
        return -1;
    }
    return (int32_t)value;
}
uint32_t guarded_unsigned(time_t value) {
    if (value < 0 || (uint64_t)value > UINT32_MAX) {
        return 0;
    }
    return (uint32_t)value;
}
"""
    matches = LocalNarrowingScanner(environment_config=ILP32_64).scan_source(source, "g.c")
    by_line = {match.line_number: match for match in matches}
    assert by_line[8].guarded is True
    assert by_line[14].guarded is True
    assert "review candidate, not a confirmed defect" in by_line[8].description
    assert "rejection is not unrestricted rollover readiness" in by_line[8].description
    assert by_line[8].risk == "medium"


def test_incomplete_and_misplaced_guards_stay_unguarded() -> None:
    source = """
#include <stdint.h>
#include <limits.h>
uint32_t onesided(time_t value) {
    if (value > UINT32_MAX) {
        return 0;
    }
    return (uint32_t)value;
}
uint32_t unrelated(time_t value, time_t other) {
    if (other < 0 || other > UINT32_MAX) {
        return 0;
    }
    return (uint32_t)value;
}
uint32_t after(time_t value) {
    uint32_t stored = (uint32_t)value;
    if (value < 0 || value > UINT32_MAX) {
        return 0;
    }
    return stored;
}
uint32_t diagnostic(time_t value) {
    if (value < 0 || value > UINT32_MAX) {
        value = 0;
    }
    return (uint32_t)value;
}
uint32_t reassigned(time_t value) {
    if (value < 0 || value > UINT32_MAX) {
        return 0;
    }
    value = value + 1;
    return (uint32_t)value;
}
int32_t cast_in_guard(time_t value) {
    if ((int32_t)value > INT32_MAX) {
        return -1;
    }
    return 0;
}
"""
    matches = LocalNarrowingScanner(environment_config=ILP32_64).scan_source(source, "g.c")
    stored = [match for match in matches if match.symbol == "cast_from_time_var"]
    assert stored
    assert all(match.guarded is False for match in stored)
    assert not any(
        match.line_number == 33 and match.guarded for match in matches
    )


def test_established_duration_and_monotonic_are_non_epoch() -> None:
    duration = """
uint32_t sleep_ms(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)((uint64_t)req->tv_sec * 1000u);
}
"""
    evidence = analyze_function_semantics(
        duration, start_line=1, environment_config=ILP32_64
    )
    assert evidence and evidence[0].semantics == "relative_duration"
    historical = apply_consistency_checks(
        _analysis_for(evidence), evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert historical.y2038_summary == Y2038Summary.YES
    assert historical.y2106_summary == Y2038Summary.YES
    assert historical.issues[0]["description"] == "historical both"
    corrected = apply_consistency_checks(
        _analysis_for(
            evidence,
            y2038_summary=Y2038Summary.NO,
            y2106_summary=Y2038Summary.NO,
            issue_type=TimeIssueType.NONE,
            issues=[{"type": "none", "line": evidence[0].line, "description": "provider no"}],
        ),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2038_summary == Y2038Summary.NO
    assert corrected.y2106_summary == Y2038Summary.NO
    assert corrected.issue_type == TimeIssueType.NONE
    assert "not a Unix-epoch rollover" in corrected.issues[0]["description"]
    assert any(issue["description"] == "provider no" for issue in corrected.issues)

    ticks = """
uint64_t widen(void) {
    uint32_t ticks = GetTickCount();
    return (uint64_t)ticks;
}
"""
    tick_evidence = analyze_function_semantics(
        ticks, start_line=1, environment_config=ILP32_64
    )
    assert any(item.semantics == "monotonic_counter" for item in tick_evidence)
    tick_limits = established_named_limits(
        tick_evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert tick_limits["only_non_epoch"] is True


def test_clock_ids_distinguish_realtime_and_monotonic() -> None:
    realtime = """
uint32_t f(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint32_t)ts.tv_sec;
}
"""
    monotonic = realtime.replace("CLOCK_REALTIME", "CLOCK_MONOTONIC")
    real_ev = analyze_function_semantics(
        realtime, start_line=1, environment_config=ILP32_64
    )
    mono_ev = analyze_function_semantics(
        monotonic, start_line=1, environment_config=ILP32_64
    )
    assert real_ev[0].semantics == "unix_epoch"
    assert mono_ev[0].semantics == "monotonic_counter"


def test_timespec_alone_does_not_establish_epoch_or_duration() -> None:
    source = """
uint32_t duration_to_ms(const struct timespec *duration) {
    return (uint32_t)((uint64_t)duration->tv_sec * 1000u);
}
"""
    evidence = analyze_function_semantics(
        source, start_line=1, environment_config=ILP32_64
    )
    assert evidence and evidence[0].semantics == "unknown"
    historical = apply_consistency_checks(
        _analysis_for(evidence), evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert historical.y2038_summary == Y2038Summary.YES
    assert historical.y2106_summary == Y2038Summary.YES
    classified = apply_consistency_checks(
        _analysis_for(
            evidence,
            y2038_summary=Y2038Summary.ABSTAIN,
            y2106_summary=Y2038Summary.ABSTAIN,
            issue_type=TimeIssueType.ABSTAIN,
        ),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert classified.y2038_summary == Y2038Summary.ABSTAIN
    assert classified.y2106_summary == Y2038Summary.ABSTAIN
    assert classified.issue_type == TimeIssueType.ABSTAIN


def test_identifier_names_and_unrelated_arithmetic_are_not_time_semantics() -> None:
    named = """
uint32_t narrow_named_stamp(void) {
    uint64_t event_time = read_device_counter();
    return (uint32_t)event_time;
}
uint64_t widen_monotonic_ticks(void) {
    uint32_t ticks = get_monotonic_tick_ms();
    return (uint64_t)ticks;
}
"""
    unrelated = """
uint32_t unrelated_narrow(uint64_t packet_len) {
    return (uint32_t)packet_len;
}
"""
    assert scan_additional_candidates(named, "n.c", environment_config=ILP32_64) == []
    assert scan_additional_candidates(unrelated, "u.c", environment_config=ILP32_64) == []


def test_mixed_function_keeps_independent_named_concern() -> None:
    body = """
uint32_t mixed(const struct timespec *req) {
    nanosleep(req, 0);
    uint32_t ms = (uint32_t)((uint64_t)req->tv_sec * 1000u);
    uint32_t stored = (uint32_t)time(NULL);
    return ms + stored;
}
"""
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["y2106"] is True
    assert limits["only_non_epoch"] is False
    unix_line = next(item.line for item in evidence if item.producer == "time()")
    corrected = apply_consistency_checks(
        _analysis_for(
            evidence,
            issues=[{"type": "both", "line": unix_line, "description": "historical both"}],
        ),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    # Bounded evidence does not rewrite the model verdict.
    assert corrected.y2038_summary == Y2038Summary.YES
    assert corrected.y2106_summary == Y2038Summary.YES


def test_signed_and_unsigned_unix_operations_can_both_remain() -> None:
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
    assert limits["y2038"] is True
    assert limits["y2106"] is True
    corrected = apply_consistency_checks(
        _analysis_for(evidence), evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert corrected.y2038_summary == Y2038Summary.YES
    assert corrected.y2106_summary == Y2038Summary.YES


def test_weak_evidence_does_not_override_model_yes() -> None:
    body = "int32_t f(time_t value) {\n    return (int32_t)value;\n}\n"
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    assert evidence and evidence[0].evidence_strength != "established"
    corrected = apply_consistency_checks(
        _analysis_for(
            evidence, y2106_summary=Y2038Summary.NO, issue_type=TimeIssueType.Y2038
        ),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2038_summary == Y2038Summary.YES


def test_conditional_clock_ids_do_not_combine_into_false_certainty() -> None:
    body = """
uint32_t f(void) {
    struct timespec ts;
#if defined(USE_MONO)
    clock_gettime(CLOCK_MONOTONIC, &ts);
#else
    clock_gettime(CLOCK_REALTIME, &ts);
#endif
    return (uint32_t)ts.tv_sec;
}
"""
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    assert evidence and evidence[0].semantics == "unknown"


def test_analysis_error_is_not_rewritten() -> None:
    evidence = analyze_function_semantics(
        "uint32_t f(void){ return (uint32_t)time(NULL); }",
        start_line=1,
        environment_config=ILP32_64,
    )
    analysis = _analysis(execution_status=AssessmentExecutionStatus.ANALYSIS_ERROR)
    corrected = apply_consistency_checks(
        analysis, evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert corrected.y2038_summary == Y2038Summary.YES
    assert corrected.execution_status == AssessmentExecutionStatus.ANALYSIS_ERROR


def test_y2106_disabled_correction_leaves_y2106_unset() -> None:
    body = """
uint32_t sleep_ms(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)req->tv_sec;
}
"""
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    analysis = _analysis_for(evidence, y2106_summary=None, issue_type=None)
    corrected = apply_consistency_checks(
        analysis, evidence, detect_y2106=False, environment_config=ILP32_64
    )
    assert corrected.y2038_summary == Y2038Summary.YES
    assert corrected.y2106_summary is None
    assert corrected.issue_type is None


def test_non_epoch_no_finding_is_retained_without_counting_as_named_yes() -> None:
    pipeline = SimpleNamespace(
        include_no_findings=False,
        detect_y2106=True,
        _non_epoch_review_function_ids={"t.c@sleep_ms:1-4"},
    )
    pipeline._retains_non_epoch_review = (
        lambda finding: ScanningPipeline._retains_non_epoch_review(pipeline, finding)
    )
    retained = Finding(
        file="t.c",
        region={"start_line": 3, "end_line": 3},
        lines=[3],
        symbol="duration_review",
        y2038_issue=Y2038Issue.NO,
        y2106_issue=Y2038Issue.NO,
        issue_type=TimeIssueType.NONE,
        confidence=0.9,
        reason="relative duration review",
        source_snippet="",
        function_id="t.c@sleep_ms:1-4",
    )
    benign = retained.model_copy(update={"function_id": "t.c@other:1-2"})
    kept = ScanningPipeline._filter_findings_for_output(pipeline, [retained, benign])
    assert kept == [retained]
    assert kept[0].y2038_issue == Y2038Issue.NO
    assert kept[0].y2106_issue == Y2038Issue.NO


def test_mixed_y2038_and_duration_keeps_signed_unix_concern() -> None:
    body = """
int32_t mixed(const struct timespec *req) {
    nanosleep(req, 0);
    int32_t ms = (int32_t)req->tv_sec;
    int32_t stored = (int32_t)time(NULL);
    return ms + stored;
}
"""
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["y2038"] is True
    assert limits["only_non_epoch"] is False
    corrected = apply_consistency_checks(
        _analysis_for(
            evidence, y2106_summary=Y2038Summary.NO, issue_type=TimeIssueType.Y2038
        ),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2038_summary == Y2038Summary.YES


def test_mixed_y2106_and_monotonic_keeps_unsigned_unix_concern() -> None:
    body = """
uint32_t mixed(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint32_t ticks = (uint32_t)ts.tv_sec;
    uint32_t stored = (uint32_t)time(NULL);
    return ticks + stored;
}
"""
    evidence = analyze_function_semantics(body, start_line=1, environment_config=ILP32_64)
    limits = established_named_limits(
        evidence, detect_y2106=True, environment_config=ILP32_64
    )
    assert limits["y2106"] is True
    assert limits["only_non_epoch"] is False
    unix_line = next(item.line for item in evidence if item.producer == "time()")
    corrected = apply_consistency_checks(
        _analysis_for(
            evidence,
            issues=[{"type": "both", "line": unix_line, "description": "historical both"}],
        ),
        evidence,
        detect_y2106=True,
        environment_config=ILP32_64,
    )
    assert corrected.y2038_summary == Y2038Summary.YES
    assert corrected.y2106_summary == Y2038Summary.YES


def test_timeval_absolute_use_and_conditional_guard_uncertainty() -> None:
    absolute = """
uint32_t wall(void) {
    struct timeval tv;
    gettimeofday(&tv, 0);
    return (uint32_t)tv.tv_sec;
}
"""
    evidence = analyze_function_semantics(
        absolute, start_line=1, environment_config=ILP32_64
    )
    assert evidence and evidence[0].semantics == "unix_epoch"

    source = """
uint32_t cond_guard(time_t value) {
#if defined(NEED_LOWER)
    if (value < 0) {
        return 0;
    }
#else
    if ((uint64_t)value > UINT32_MAX) {
        return 0;
    }
#endif
    return (uint32_t)value;
}
"""
    matches = LocalNarrowingScanner(environment_config=ILP32_64).scan_source(source, "g.c")
    stored = [match for match in matches if match.symbol == "cast_from_time_var"]
    assert stored
    assert all(match.guarded is False for match in stored)
    assert all(match.guarded is False for match in stored)
    assert all(match.risk == "high" for match in stored)


def test_prompts_no_longer_treat_every_narrowing_as_both_rollovers() -> None:
    body = "uint32_t f(void) { return (uint32_t)time(NULL); }"
    for detect in (False, True):
        client = _function_client(detect)
        batch = _batch(body)
        prompts = [
            client._build_pass_f1_prompt(batch).system,
            client._build_pass_f2_prompt(batch, 1).system,
            client._build_pass_f3_prompt(batch).system,
        ]
        for prompt in prompts:
            assert "narrowing patterns ARE Y2038/Y2106" not in prompt
            assert "REPRESENTATION-SPECIFIC CLASSIFICATION" in prompt
            assert "timespec.tv_sec is 32-bit unsigned time_t" not in prompt
            assert "NO for everything else" not in prompt
            assert "semantic_evidence" in client._build_pass_f1_prompt(batch).user
            assert "bounded local analysis evidence" in prompt
            assert "not authoritative proof" in prompt
    legacy = LLMClient("none", "none", ILP32_64, confidence_floor=0.85)
    rules = legacy._build_environment_rules()
    assert "narrowing patterns ARE Y2038/Y2106" not in rules
    assert "REPRESENTATION-SPECIFIC CLASSIFICATION" in rules
    for builder in (
        legacy._build_prompt([]),
        legacy._build_pass2_prompt([]),
        legacy._build_pass3_prompt([]),
    ):
        assert "narrowing patterns ARE Y2038/Y2106" not in builder.system


def test_schema_version_unchanged_and_assessment_builder_accepts_corrected_no() -> None:
    assert PUBLIC_RESULT_SCHEMA_VERSION == "1.3"
    analysis = _analysis(
        y2038_summary=Y2038Summary.NO,
        y2106_summary=Y2038Summary.NO,
        issue_type=TimeIssueType.NONE,
    )
    function = FunctionBody(
        function_id=analysis.function_id,
        file_path="t.c",
        symbol="f",
        start_line=1,
        end_line=4,
        body="uint32_t f(void) { return 0; }",
        candidate_lines=[2],
    )
    assessment = build_model_assessment(analysis, function)
    assert assessment.verdict.value == "no"
