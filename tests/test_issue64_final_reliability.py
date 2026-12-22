# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Final Issue #64 reliability checks for advisory evidence and guard recognition."""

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
    conversion_guard_status,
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
        "function_id": "t.c@f:1-8",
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


def _guarded(source: str, dest_signedness: str) -> bool:
    lines = source.splitlines()
    conversion_index = max(
        index
        for index, line in enumerate(lines)
        if "value" in line and ("int32_t" in line or "uint32_t" in line)
    )
    guarded, _evidence = conversion_guard_status(
        lines,
        var_name="value",
        dest_width=32,
        dest_signedness=dest_signedness,
        conversion_index=conversion_index,
    )
    return guarded


def test_advisory_evidence_does_not_rewrite_named_verdicts() -> None:
    unsigned = analyze_function_semantics(
        "uint32_t f(void) { return (uint32_t)time(NULL); }",
        start_line=1,
        environment_config=ILP32_64,
    )
    unknown = analyze_function_semantics(
        "uint32_t f(const struct timespec *ts) { return (uint32_t)ts->tv_sec; }",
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
    for evidence in (unsigned, unknown, duration):
        corrected = apply_consistency_checks(
            _analysis(evidence[0].line),
            evidence,
            detect_y2106=True,
            environment_config=ILP32_64,
        )
        assert corrected.y2038_summary == Y2038Summary.YES
        assert corrected.y2106_summary == Y2038Summary.YES
        assert corrected.issue_type == TimeIssueType.BOTH
        assert corrected.issues[0]["description"] == "historical both"

    negative = apply_consistency_checks(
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
    assert negative.y2038_summary == Y2038Summary.NO
    assert negative.y2106_summary == Y2038Summary.NO
    assert "not a Unix-epoch rollover" in negative.issues[0]["description"]
    assert any(issue["description"] == "provider no" for issue in negative.issues)


def test_narrow_guard_recognition_cases() -> None:
    assert _guarded(
        """
int32_t f(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) return -1;
    return (int32_t)value;
}
""",
        "signed",
    )
    assert not _guarded(
        """
int32_t f(time_t value) {
    if (value < INT32_MIN && value > INT32_MAX) return -1;
    return (int32_t)value;
}
""",
        "signed",
    )
    assert _guarded(
        """
uint32_t f(time_t value) {
    if (value < 0 || (uint64_t)value > UINT32_MAX) return 0;
    return (uint32_t)value;
}
""",
        "unsigned",
    )
    assert not _guarded(
        """
uint32_t f(time_t value) {
    if (value < 0 && (uint64_t)value > UINT32_MAX) return 0;
    return (uint32_t)value;
}
""",
        "unsigned",
    )
    assert not _guarded(
        """
int32_t f(time_t value, int flag) {
    if (value < INT32_MIN || value > INT32_MAX) {
        if (flag)
            return -1;
    }
    return (int32_t)value;
}
""",
        "signed",
    )
    assert not _guarded(
        """
int32_t f(time_t value) {
    if (!(value < INT32_MIN || value > INT32_MAX)) return -1;
    return (int32_t)value;
}
""",
        "signed",
    )
    assert not _guarded(
        """
int32_t f(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) {
        log_it();
    }
    return -1;
    return (int32_t)value;
}
""",
        "signed",
    )
    assert not _guarded(
        """
int32_t f(time_t value, int flag) {
    if (flag) {
        if (value < INT32_MIN || value > INT32_MAX) return -1;
    }
    return (int32_t)value;
}
""",
        "signed",
    )
    assert not _guarded(
        """
int32_t f(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) return -1;
    value = value + 1;
    return (int32_t)value;
}
""",
        "signed",
    )
    assert not _guarded(
        """
int32_t convert(time_t value, int flag)
{
    if (flag)
        if (value < INT32_MIN || value > INT32_MAX)
            return -1;

    return (int32_t)value;
}
""",
        "signed",
    )
    assert not _guarded(
        """
int32_t convert(time_t value, int flag)
{
    if (value < INT32_MIN || value > INT32_MAX)
        flag && (exit(1), 1);

    return (int32_t)value;
}
""",
        "signed",
    )

    source = """
int32_t signed_ok(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) return -1;
    return (int32_t)value;
}
uint32_t unsigned_ok(time_t value) {
    if (value < 0 || (uint64_t)value > UINT32_MAX) return 0;
    return (uint32_t)value;
}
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
    by_line = {match.line_number: match for match in matches if "cast_from_time" in match.symbol}
    assert by_line[4].guarded is True
    assert by_line[8].guarded is True
    assert "rejection is not unrestricted rollover readiness" in by_line[4].description
    assert by_line[20].guarded is False
    assert by_line[4].risk == "medium"
    assert by_line[20].risk == "high"


class _StubClient:
    def __init__(self, verdicts, *, detect_y2106=True, errors=()):
        self.verdicts = verdicts
        self.detect_y2106 = detect_y2106
        self.errors = set(errors)
        self.llm_type = "stub"
        self.model = "stub"

    def _analysis(self, function_batch):
        out = []
        for function in function_batch.functions:
            if function.symbol in self.errors:
                out.append(
                    FunctionAnalysis(
                        function_id=function.function_id,
                        y2038_summary=Y2038Summary.ABSTAIN,
                        y2106_summary=Y2038Summary.ABSTAIN if self.detect_y2106 else None,
                        issue_type=TimeIssueType.ABSTAIN if self.detect_y2106 else None,
                        confidence=0.0,
                        issues=[{"type": "analysis_error", "line": function.start_line, "description": "provider failure"}],
                        needs_more_context=False,
                        needs=[],
                        execution_status=AssessmentExecutionStatus.ANALYSIS_ERROR,
                    )
                )
                continue
            y2038, y2106, issue_type = self.verdicts[function.symbol]
            line = function.candidate_lines[0] if function.candidate_lines else function.start_line
            out.append(
                FunctionAnalysis(
                    function_id=function.function_id,
                    y2038_summary=Y2038Summary(y2038),
                    y2106_summary=Y2038Summary(y2106) if self.detect_y2106 else None,
                    issue_type=TimeIssueType(issue_type) if self.detect_y2106 else None,
                    confidence=0.91,
                    issues=[{"type": issue_type, "line": line, "description": f"mocked {function.symbol}"}],
                    needs_more_context=y2038 == "abstain",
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


def _scan(tmp_path: Path, source: str, verdicts: dict, *, y2106=True, errors=()):
    root = tmp_path / "src"
    root.mkdir(parents=True)
    (root / "case.c").write_text(source, encoding="utf-8")
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(ENV64),
        detect_y2106=y2106,
        include_no_findings=True,
        enable_llm_logging=True,
        allow_raw_code_logging=True,
    )
    stub = _StubClient(verdicts, detect_y2106=y2106, errors=errors)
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


def _finding(results, symbol: str):
    return next(item for item in results.findings if item.function_id and symbol in item.function_id)


def _assessment(results, symbol: str):
    return next(item for item in results.assessments if symbol in item.function_id)


def test_publication_consistency_for_classified_responses(tmp_path: Path) -> None:
    source = """
#include <stdint.h>
#include <time.h>
int32_t signed_unix(void) { return (int32_t)time(NULL); }
uint32_t unsigned_unix(void) { return (uint32_t)time(NULL); }
void both_unix(void) {
    int32_t a = (int32_t)time(NULL);
    uint32_t b = (uint32_t)time(NULL);
    (void)a; (void)b;
}
uint32_t duration_ms(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)req->tv_sec;
}
uint32_t unknown_stamp(const struct timespec *ts) {
    return (uint32_t)ts->tv_sec;
}
uint32_t mixed(const struct timespec *req) {
    nanosleep(req, 0);
    uint32_t ms = (uint32_t)req->tv_sec;
    return ms + (uint32_t)time(NULL);
}
uint32_t broken(void) { return (uint32_t)time(NULL); }
"""
    results = _scan(
        tmp_path,
        source,
        {
            "signed_unix": ("yes", "no", "y2038"),
            "unsigned_unix": ("no", "yes", "y2106"),
            "both_unix": ("yes", "yes", "both"),
            "duration_ms": ("no", "no", "none"),
            "unknown_stamp": ("abstain", "abstain", "abstain"),
            "mixed": ("yes", "yes", "both"),
        },
        errors=("broken",),
    )
    expected = {
        "signed_unix": ("yes", "no", "y2038", "yes"),
        "unsigned_unix": ("no", "yes", "y2106", "yes"),
        "both_unix": ("yes", "yes", "both", "yes"),
        "duration_ms": ("no", "no", "none", "no"),
        "unknown_stamp": ("abstain", "abstain", "abstain", "abstain"),
        "mixed": ("yes", "yes", "both", "yes"),
    }
    for symbol, (y2038, y2106, issue_type, verdict) in expected.items():
        finding = _finding(results, symbol)
        assessment = _assessment(results, symbol)
        assert finding.y2038_issue.value == y2038
        assert finding.y2106_issue.value == y2106
        assert finding.issue_type.value == issue_type
        assert assessment.verdict.value == verdict
        if symbol == "duration_ms":
            assert finding.symbol == "time_review"
            assert finding.issues[0]["type"] == "time_review"
            assert any(issue.get("type") == "none" for issue in finding.issues)
        else:
            assert finding.symbol == issue_type
            assert finding.issues[0]["type"] == issue_type
            assert finding.reason == f"mocked {symbol}"

    duration = _finding(results, "duration_ms")
    assert duration.reason != "mocked duration_ms" or any(
        issue.get("description") == "mocked duration_ms" for issue in duration.issues
    )
    assert any(issue.get("description") == "mocked duration_ms" for issue in duration.issues)
    assert "not a Unix-epoch rollover" in duration.issues[0]["description"]

    broken = _assessment(results, "broken")
    assert broken.execution_status.value == "analysis_error"
    assert broken.verdict is None

    out = tmp_path / "findings.json"
    ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(ENV64),
    ).save_results(results, str(out))
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.3"
    unsigned = next(item for item in payload["findings"] if "unsigned_unix" in item["function_id"])
    assert unsigned["y2038_issue"] == "no"
    assert unsigned["y2106_issue"] == "yes"
    assert unsigned["issue_type"] == "y2106"
    assert unsigned["symbol"] == "y2106"
    assert unsigned["issues"][0]["type"] == "y2106"

    from report_renderer.core import load_scan_document, normalize_findings
    from report_renderer.renderers import render_html, render_text
    from report_renderer.sarif.publish import write_sarif_document
    from tacs.core.schema import ScanResults

    doc = load_scan_document(out)
    rendered = normalize_findings(doc.findings, strict=False)
    text = render_text(rendered.findings)
    html = render_html(rendered.findings, title="issue64-final", group_by="file")
    sarif_path = tmp_path / "findings.sarif"
    write_sarif_document(ScanResults.model_validate(payload), sarif_path)
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert "Time Safe" not in text
    assert "Time Safe" not in html
    assert len(sarif["runs"][0]["results"]) == len(payload["candidates"])

    session = "\n".join(path.read_text(encoding="utf-8") for path in (tmp_path / "session").rglob("*_output.json"))
    assert "mocked unsigned_unix" in session
    assert '"y2038_summary": "no"' in session


def test_y2106_disabled_publication_leaves_y2106_unset(tmp_path: Path) -> None:
    source = """
#include <stdint.h>
uint32_t duration_ms(const struct timespec *req) {
    nanosleep(req, 0);
    return (uint32_t)req->tv_sec;
}
"""
    results = _scan(
        tmp_path,
        source,
        {"duration_ms": ("no", "no", "none")},
        y2106=False,
    )
    finding = _finding(results, "duration_ms")
    assessment = _assessment(results, "duration_ms")
    assert finding.y2038_issue.value == "no"
    assert finding.y2106_issue is None
    assert finding.issue_type is None
    assert assessment.verdict.value == "no"
