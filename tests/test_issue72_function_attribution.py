# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Issue #72 deterministic compatibility-finding function attribution."""

from __future__ import annotations

import json
from pathlib import Path

from tacs.core.function_schemas import (
    FunctionAnalysis,
    FunctionBody,
    Y2038Summary,
)
from tacs.core.pipeline import ScanningPipeline
from tacs.core.report_writer import write_public_report
from tacs.core.scan_session import ScanSession
from tacs.core.schema import (
    Finding,
    Metrics,
    RunAnalysisStatus,
    ScanMetadata,
    ScanResults,
    TimeIssueType,
    Y2038Issue,
)

SCANNER = Path("src/tacs/python/y2038scan_fast_json_group.py")
RULES = Path("src/tacs/rules/y2038_sample_rules.json")
ENV32 = Path("tests/patterns/env_configs/ilp32_signed_32bit.json")
ENV64 = Path("tests/patterns/env_configs/ilp32_signed_64bit.json")

ATTRIBUTION_SOURCE = """\
#include <stdint.h>
#include <time.h>

int32_t store_unix(void) {
    time_t now = time(NULL);
    time_t later = now;
    return (int32_t)later;
}

uint32_t store_unsigned(void) {
    return (uint32_t)time(NULL);
}

int add_ints(int left, int right) {
    return left + right;
}

time_t global_stamp;

int32_t read_global(void) {
    return (int32_t)global_stamp;
}
"""


def _pipeline(**kwargs) -> ScanningPipeline:
    options = {
        "scanner_path": str(SCANNER),
        "llm_type": "none",
        "model": "none",
        "environment_config_path": str(ENV32),
    }
    options.update(kwargs)
    return ScanningPipeline(**options)


def _write_root(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "src"
    root.mkdir(parents=True)
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _scan(
    tmp_path: Path,
    files: dict[str, str],
    *,
    include_patterns: list[str] | None = None,
    **pipeline_kwargs,
):
    root = _write_root(tmp_path, files)
    pipeline = _pipeline(**pipeline_kwargs)
    results = pipeline.scan(
        root_path=str(root),
        rules_path=str(RULES),
        include_patterns=include_patterns or ["**/*.c", "**/*.h", "**/*.cpp"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(tmp_path / "session"),
    )
    out = tmp_path / "findings.json"
    pipeline.save_results(results, str(out))
    payload = json.loads(out.read_text(encoding="utf-8"))
    return results, payload, pipeline


def _established_ids(pipeline: ScanningPipeline) -> set[str]:
    return {
        func.function_id
        for func in (getattr(pipeline, "_canonical_evidence_functions", None) or [])
    }


def _finding_by_id(results, function_id: str):
    return next(item for item in results.findings if item.function_id == function_id)


def test_f01_known_function_identity_preserved_in_memory_and_report(tmp_path: Path) -> None:
    function = FunctionBody(
        function_id="case.c@store_unix:4-8",
        file_path=str(tmp_path / "case.c"),
        symbol="store_unix",
        start_line=4,
        end_line=8,
        body="int32_t store_unix(void) {\n    time_t now = time(NULL);\n    return (int32_t)now;\n}\n",
        candidate_lines=[5, 6],
    )
    pipeline = _pipeline()
    session = ScanSession(root_path=str(tmp_path), output_base=str(tmp_path / "out"))
    findings = pipeline._run_pass_f1([function], session)
    assert len(findings) == 1
    assert findings[0].function_id == function.function_id
    assert findings[0].symbol == ""
    assert findings[0].reason == "LLM disabled (--llm none)"
    assert findings[0].y2038_issue == Y2038Issue.ABSTAIN
    assert findings[0].confidence == 0.0

    results, payload, scanned = _scan(tmp_path, {"case.c": ATTRIBUTION_SOURCE})
    expected = "case.c@store_unix:4-8"
    memory = _finding_by_id(results, expected)
    published = next(row for row in payload["findings"] if row["function_id"] == expected)
    assert memory.function_id == expected
    assert published["function_id"] == expected
    assert expected in _established_ids(scanned)
    assert memory.symbol == ""
    assert published["symbol"] == ""
    assert payload["schema_version"] == "1.3"
    assert payload["meta"]["analysis_status"] == "not_requested"
    assert payload["assessments"] == []


def test_f02_multiple_functions_remain_independently_attributable(tmp_path: Path) -> None:
    results, payload, _pipeline_obj = _scan(tmp_path, {"case.c": ATTRIBUTION_SOURCE})
    ids = {item.function_id for item in results.findings}
    assert ids == {"case.c@store_unix:4-8", "case.c@store_unsigned:10-12"}
    assert {row["function_id"] for row in payload["findings"]} == ids
    assert all(item.symbol == "" for item in results.findings)
    assert "case.c@add_ints:15-17" not in ids


def test_f03_multiple_candidates_in_one_function_share_one_finding(tmp_path: Path) -> None:
    results, payload, _pipeline_obj = _scan(tmp_path, {"case.c": ATTRIBUTION_SOURCE})
    grouped = [
        item
        for item in results.candidates
        if item.function_id == "case.c@store_unix:4-8"
    ]
    assert len(grouped) >= 2
    findings = [item for item in results.findings if item.function_id == "case.c@store_unix:4-8"]
    assert len(findings) == 1
    assert len(payload["candidates"]) == len(results.candidates)
    assert {item.candidate_id for item in results.candidates} == {
        row["candidate_id"] for row in payload["candidates"]
    }


def test_f04_distinct_candidate_symbols_do_not_select_a_finding_symbol(tmp_path: Path) -> None:
    results, payload, _pipeline_obj = _scan(tmp_path, {"case.c": ATTRIBUTION_SOURCE})
    symbols = {
        item.symbol
        for item in results.candidates
        if item.function_id == "case.c@store_unix:4-8"
    }
    assert "time" in symbols
    assert "time_t" in symbols
    finding = _finding_by_id(results, "case.c@store_unix:4-8")
    published = next(
        row for row in payload["findings"] if row["function_id"] == "case.c@store_unix:4-8"
    )
    assert finding.symbol == ""
    assert published["symbol"] == ""
    assert {item.symbol for item in results.candidates if item.function_id == finding.function_id} == symbols


def test_f05_ungrouped_candidates_stay_ungrouped(tmp_path: Path) -> None:
    results, payload, _pipeline_obj = _scan(tmp_path, {"case.c": ATTRIBUTION_SOURCE})
    ungrouped = [item for item in results.candidates if item.function_id is None]
    assert ungrouped
    assert all(item.analysis_coverage.value == "ungrouped" for item in ungrouped)
    assert any(item.file == "case.c" and item.symbol == "time_t" for item in ungrouped)
    assert len(results.findings) == 2
    assert all(item.function_id != "unknown" for item in results.findings)
    published_ungrouped = [row for row in payload["candidates"] if row["function_id"] is None]
    assert len(published_ungrouped) == len(ungrouped)


def test_f06_missing_or_blank_function_attribution_still_publishes_unknown(
    tmp_path: Path,
) -> None:
    def finding(function_id: str | None) -> Finding:
        return Finding(
            file="a.c",
            region={"start_line": 1, "end_line": 1},
            lines=[1],
            symbol="",
            confidence=0.0,
            reason="LLM disabled (--llm none)",
            source_snippet="time_t t;",
            y2038_issue=Y2038Issue.ABSTAIN,
            function_id=function_id,
        )

    results = ScanResults(
        schema_version="1.3",
        meta=ScanMetadata(
            root=".",
            rules_path="rules.json",
            model="none",
            llm_provider="none",
            confidence_floor=0.85,
            metrics=Metrics(
                total_files=1,
                total_lines=1,
                total_chars=10,
                total_words=2,
                max_line_length=10,
                avg_line_length=10.0,
                max_file_length=1,
                avg_file_length=1.0,
            ),
            timestamp="2026-01-01T00:00:00Z",
            analysis_status=RunAnalysisStatus.NOT_REQUESTED,
        ),
        candidates=[],
        assessments=[],
        findings=[finding("a.c@f:1-1"), finding(None), finding("  ")],
    )
    out = tmp_path / "findings.json"
    write_public_report(results, out)
    rows = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert [row["function_id"] for row in rows] == ["a.c@f:1-1", "unknown", "unknown"]
    assert results.findings[1].function_id is None
    assert results.findings[2].function_id == "  "


def test_f07_duplicate_function_names_keep_distinct_identifiers(tmp_path: Path) -> None:
    files = {
        "same_name_a.c": (
            "#include <stdint.h>\n#include <time.h>\n"
            "int32_t stamp(void) {\n    return (int32_t)time(NULL);\n}\n"
        ),
        "same_name_b.c": (
            "#include <stdint.h>\n#include <time.h>\n"
            "int32_t stamp(void) {\n    return (int32_t)time(NULL);\n}\n"
            "static int32_t hidden(void) {\n    return (int32_t)time(NULL);\n}\n"
        ),
        "same_name_c.c": (
            "#include <stdint.h>\n#include <time.h>\n"
            "static int32_t hidden(void) {\n    return (int32_t)time(NULL);\n}\n"
        ),
    }
    results, payload, pipeline = _scan(tmp_path, files)
    ids = {item.function_id for item in results.findings}
    assert "same_name_a.c@stamp:3-5" in ids
    assert "same_name_b.c@stamp:3-5" in ids
    assert "same_name_b.c@hidden:6-8" in ids
    assert "same_name_c.c@hidden:3-5" in ids
    assert len(ids) == 4
    assert ids <= _established_ids(pipeline)
    assert {row["function_id"] for row in payload["findings"]} == ids
    assert all(item.symbol == "" for item in results.findings)


def test_f08_cpp_overloads_and_conditional_branches_keep_established_ids(
    tmp_path: Path,
) -> None:
    files = {
        "methods.cpp": (
            "#include <stdint.h>\n#include <time.h>\n"
            "class Clock {\npublic:\n"
            "    int32_t now() {\n        return (int32_t)time(NULL);\n    }\n"
            "    int32_t now(int skew) {\n        return (int32_t)time(NULL) + skew;\n    }\n"
            "};\n"
        ),
        "conditional.c": (
            "#include <stdint.h>\n#include <time.h>\n"
            "int32_t maybe_stamp(void) {\n"
            "#if defined(USE_TIME)\n"
            "    return (int32_t)time(NULL);\n"
            "#else\n"
            "    return 0;\n"
            "#endif\n"
            "}\n"
        ),
    }
    results, payload, pipeline = _scan(tmp_path, files)
    ids = {item.function_id for item in results.findings}
    assert "methods.cpp@now:5-7" in ids
    assert "methods.cpp@now:8-10" in ids
    assert "conditional.c@maybe_stamp:3-9" in ids
    assert ids <= _established_ids(pipeline)
    candidate_ids = {item.function_id for item in results.candidates if item.function_id}
    assert candidate_ids <= ids
    assert {row["function_id"] for row in payload["findings"]} == ids
    assert all(item.symbol == "" for item in results.findings)


def test_f09_split_analysis_units_keep_exact_part_identifiers(tmp_path: Path) -> None:
    lines = [
        "#include <stdint.h>",
        "#include <time.h>",
        "int32_t big_stamp(void) {",
        "    time_t first = time(NULL);",
    ]
    lines.extend(f"    int pad{index} = {index};" for index in range(12))
    lines.append("    time_t second = time(NULL);")
    lines.append("    return (int32_t)first + (int32_t)second;")
    lines.append("}")
    source = "\n".join(lines) + "\n"
    results, payload, pipeline = _scan(
        tmp_path,
        {"big.c": source},
        max_function_lines=6,
    )
    established = _established_ids(pipeline)
    finding_ids = {item.function_id for item in results.findings}
    assert finding_ids
    assert all(fid and ":part" in fid for fid in finding_ids)
    parent_ids = {
        func.original_function_id
        for func in (pipeline._canonical_evidence_functions or [])
        if getattr(func, "is_partial", False)
    }
    assert parent_ids
    assert finding_ids.isdisjoint(parent_ids)
    assert finding_ids <= established
    candidate_ids = {item.function_id for item in results.candidates if item.function_id}
    assert candidate_ids
    assert candidate_ids <= finding_ids
    assert {row["function_id"] for row in payload["findings"]} == finding_ids
    assert all(item.symbol == "" for item in results.findings)


def test_f10_zero_candidate_scan_remains_valid(tmp_path: Path) -> None:
    results, payload, _pipeline_obj = _scan(
        tmp_path,
        {"empty.c": "int add_ints(int left, int right) {\n    return left + right;\n}\n"},
    )
    assert results.candidates == []
    assert results.findings == []
    assert results.assessments == []
    assert payload["schema_version"] == "1.3"
    assert payload["candidates"] == []
    assert payload["findings"] == []
    assert payload["assessments"] == []
    assert payload["meta"]["analysis_status"] == "not_requested"


class _StubClient:
    def __init__(self, verdicts, *, detect_y2106=True):
        self.verdicts = verdicts
        self.detect_y2106 = detect_y2106
        self.llm_type = "stub"
        self.model = "stub"

    def _analysis(self, function_batch):
        out = []
        for function in function_batch.functions:
            spec = self.verdicts.get(function.symbol)
            if spec is None:
                out.append(
                    FunctionAnalysis(
                        function_id=function.function_id,
                        y2038_summary=Y2038Summary.NO,
                        y2106_summary=Y2038Summary.NO if self.detect_y2106 else None,
                        issue_type=TimeIssueType.NONE if self.detect_y2106 else None,
                        confidence=0.91,
                        issues=[],
                        needs_more_context=False,
                        needs=[],
                    )
                )
                continue
            y2038, y2106, issue_type = spec
            line = function.candidate_lines[0] if function.candidate_lines else function.start_line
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


def test_f11_mocked_llm_findings_keep_existing_identifiers_and_symbols(
    tmp_path: Path,
) -> None:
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
int no_issue_name(void) {
    time_t now = time(NULL);
    return now != 0;
}
"""
    root = tmp_path / "src"
    root.mkdir()
    (root / "case.c").write_text(source, encoding="utf-8")
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(ENV64),
        detect_y2106=True,
        include_no_findings=True,
    )
    stub = _StubClient(
        {
            "unsigned_unix": ("no", "yes", "y2106"),
            "duration_ms": ("no", "no", "none"),
        }
    )
    pipeline.function_llm_client = stub
    pipeline.llm_type = "stub"
    results = pipeline.scan(
        root_path=str(root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(tmp_path / "session"),
    )
    unsigned = next(item for item in results.findings if item.function_id and "unsigned_unix" in item.function_id)
    duration_findings = [
        item for item in results.findings if item.function_id == "case.c@duration_ms:7-10"
    ]
    named = next(item for item in results.findings if item.function_id and "no_issue_name" in item.function_id)
    assert unsigned.function_id == "case.c@unsigned_unix:4-6"
    assert named.function_id == "case.c@no_issue_name:11-14"
    assert unsigned.symbol == "y2106"
    assert {item.symbol for item in duration_findings} == {"none", "time_review"}
    assert named.symbol == "no_issue_name"
    assert unsigned.y2106_issue.value == "yes"
    assert all(item.y2038_issue.value == "no" for item in duration_findings)
    assert all(item.y2106_issue.value == "no" for item in duration_findings)
    unsigned_assessment = next(
        item for item in results.assessments if "unsigned_unix" in item.function_id
    )
    assert unsigned_assessment.verdict.value == "yes"
    assert unsigned_assessment.confidence == 0.91
    assert results.meta.analysis_status.value == "complete"
    out = tmp_path / "findings.json"
    pipeline.save_results(results, str(out))
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.3"
    published = {row["function_id"]: row for row in payload["findings"]}
    assert published[unsigned.function_id]["symbol"] == "y2106"
    assert published[named.function_id]["symbol"] == "no_issue_name"
