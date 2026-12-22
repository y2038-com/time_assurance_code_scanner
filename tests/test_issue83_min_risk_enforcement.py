# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Issue #83 inclusive --min-risk enforcement regressions."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

import tacs.batch_repo_scan as brs
from tacs.cli import app
from tacs.core.candidate_utils import (
    CandidateRiskError,
    apply_minimum_risk,
    prepare_candidates,
    published_candidate_id,
    reconcile_published_origin_candidate_ids,
    require_supported_min_risk,
)
from tacs.core.function_schemas import FunctionAnalysis, Y2038Summary
from tacs.core.ir_adapter import IRAdapter
from tacs.core.logging_config import configure_logging
from tacs.core.pipeline import ScanningPipeline
from tacs.core.schema import (
    PUBLIC_RESULT_SCHEMA_VERSION,
    CallResolutionBasis,
    CallResolutionState,
    Candidate,
    PropagationArgument,
    PropagationCallSite,
    PropagationKind,
    PropagationParameter,
    PropagationPath,
    PropagationResolution,
    TimeIssueType,
    TimeSemantic,
)

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "src" / "tacs" / "rules" / "y2038_sample_rules.json"
CI_ENV = REPO / "configs" / "ci.ilp32_signed_32bit.env_config.json"
ENV64 = REPO / "tests" / "patterns" / "env_configs" / "ilp32_signed_64bit.json"
LP64_ENV = REPO / "tests" / "patterns" / "env_configs" / "lp64_signed_64bit.json"
SCANNER = REPO / "src" / "tacs" / "python" / "y2038scan_fast_json_group.py"

CATALOG = """\
#include <time.h>
void catalog_fn(void) {
    time_t now = time(NULL);
    DWORD ticks = 1;
    (void)now;
    (void)ticks;
}
"""

CAST_MEDIUM = """\
int heuristic_narrow(void) {
    int timestamp = 0;
    int narrowed = timestamp;
    return narrowed;
}
int explicit_cast(void) {
    return (int)time(0);
}
"""

DEFINE = """\
#define SECONDS_PER_MINUTE 60
#define TIME_T_ALIAS time_t
int define_fn(void) {
    return SECONDS_PER_MINUTE;
}
"""

ARITHMETIC = """\
#include <time.h>
void arithmetic_fn(void) {
    time_t t = 0;
    t = t + 60;
    t = t + 2000000;
    t = t + 2000000000;
    (void)t;
}
"""

NARROW_MEDIUM = """\
#include <stdint.h>
#include <limits.h>
int32_t guarded_signed(time_t value) {
    if (value < INT32_MIN || value > INT32_MAX) {
        return -1;
    }
    return (int32_t)value;
}
"""

ISSUE64_MEDIUM = """\
#include <stdint.h>
uint32_t unsigned_unix(time_t value) {
    if (value < 0 || (uint64_t)value > UINT32_MAX) {
        return 0;
    }
    return (uint32_t)value;
}
"""

PROPAGATION = """\
#include <stdint.h>
#include <time.h>
struct stored_event { int32_t unix_seconds; };
static void save_event(struct stored_event *dst, int64_t epoch_seconds)
{
    dst->unix_seconds = (int32_t)epoch_seconds;
}
static void record_current_event(struct stored_event *dst)
{
    save_event(dst, (int64_t)time(NULL));
}
"""

IO_FORMATTED = """\
#include <stdio.h>
#include <time.h>
void emit_stamp(void) {
    time_t t = time(NULL);
    printf("%lld", t);
}
"""

IO_IOCTL = """\
#include <time.h>
int ioctl(int fd, unsigned long request, ...);
void set_device_time(int fd) {
    time_t timestamp;
    ioctl(fd, 1, &timestamp);
}
"""

IO_RAW = """\
#include <time.h>
#include <unistd.h>
void raw_write(int fd) {
    time_t t = time(NULL);
    write(fd, &t, sizeof(t));
}
"""

MIXED = """\
#include <time.h>
void mixed_fn(void) {
    time_t now = time(NULL);
    now = now + 2000000;
    (void)now;
}
"""

BELOW_ONLY = """\
#include <time.h>
time_t stamp;
void below_only(void) {
    stamp = stamp + 2000000;
}
"""

GROUPED_AND_UNGROUPED = """\
#include <time.h>
time_t global_stamp;
void grouped_fn(void) {
    time_t now = time(NULL);
    now = now + 2000000;
    (void)now;
}
"""

DEFINES_ONLY = """\
#define SECONDS_PER_HOUR 3600
#define SECONDS_PER_DAY 86400
"""

EMPTY = """\
int add_ints(int left, int right) {
    return left + right;
}
"""

CONTEXT = """\
#include <stdint.h>
#include <time.h>
struct stored_event { int32_t unix_seconds; };
static void save_event(struct stored_event *dst, int64_t epoch_seconds)
{
    dst->unix_seconds = (int32_t)epoch_seconds;
}
static void record_current_event(struct stored_event *dst)
{
    time_t now = time(NULL);
    now = now + 2000000;
    save_event(dst, (int64_t)now);
}
"""


@pytest.fixture(autouse=True)
def _scan_from_tmp_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


def _write_root(tmp_path: Path, name: str, source: str, filename: str = "case.c") -> Path:
    root = tmp_path / name
    root.mkdir()
    (root / filename).write_text(source, encoding="utf-8")
    return root


def _scan_cli(
    root: Path,
    out: Path,
    *,
    min_risk: str | None = "medium",
    extra: list[str] | None = None,
    env_config: Path = CI_ENV,
) -> object:
    args = [
        "scan",
        "--root",
        str(root),
        "--rules",
        str(RULES),
        "--env-config",
        str(env_config),
        "--llm",
        "none",
        "--out",
        str(out),
        "--log-level",
        "INFO",
    ]
    if min_risk is not None:
        args.extend(["--min-risk", min_risk])
    if extra:
        args.extend(extra)
    return CliRunner().invoke(app, args)


def _load_report(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _candidate_ids(report: dict) -> set[str]:
    return {row["candidate_id"] for row in report["candidates"]}


def _published_count(stderr: str) -> int:
    lines = [
        line for line in stderr.splitlines() if "Published review candidates:" in line
    ]
    assert len(lines) == 1, stderr
    return int(lines[0].rsplit(":", 1)[1].strip())


def _scan_report(
    tmp_path: Path,
    name: str,
    source: str,
    *,
    min_risk: str | None = "medium",
    env_config: Path = CI_ENV,
    extra: list[str] | None = None,
    filename: str = "case.c",
) -> tuple[object, dict]:
    root = _write_root(tmp_path, name, source, filename=filename)
    out = tmp_path / f"{name}.json"
    result = _scan_cli(
        root, out, min_risk=min_risk, extra=extra, env_config=env_config
    )
    assert result.exit_code == 0, result.stderr
    return result, _load_report(out)


def _make_candidate(**overrides) -> Candidate:
    values = {
        "file": "/tmp/case.c",
        "line": 1,
        "symbol": "time",
        "one_line_snippet": "time_t now = time(NULL);",
        "risk": "high",
        "description": "Gets time since epoch in a time_t",
        "col_start": 0,
        "col_end": 0,
        "discovery_method": "catalog_symbol_match",
        "rule_id": "TACS-RULE-0040",
    }
    values.update(overrides)
    return Candidate(**values)


def _assert_reference_integrity(report: dict) -> None:
    published = _candidate_ids(report)
    for candidate in report["candidates"]:
        for path in candidate.get("propagation_paths") or []:
            for origin in path.get("origin_candidate_ids") or []:
                assert origin in published
    for assessment in report.get("assessments") or []:
        for cid in assessment.get("candidate_ids") or []:
            assert cid in published
    for finding in report.get("findings") or []:
        if finding.get("function_id"):
            matching = [
                row
                for row in report["candidates"]
                if row.get("function_id") == finding["function_id"]
            ]
            assert matching


class _StubClient:
    def __init__(self) -> None:
        self.seen: list[dict] = []
        self.llm_type = "stub"
        self.model = "stub"
        self.detect_y2106 = False

    def _analysis(self, function_batch):
        out = []
        for function in function_batch.functions:
            self.seen.append(
                {
                    "function_id": function.function_id,
                    "symbol": function.symbol,
                    "body": function.body,
                    "candidate_ids": list(function.candidate_ids or []),
                    "candidate_lines": list(function.candidate_lines or []),
                }
            )
            out.append(
                FunctionAnalysis(
                    function_id=function.function_id,
                    y2038_summary=Y2038Summary.ABSTAIN,
                    y2106_summary=None,
                    issue_type=None,
                    confidence=0.91,
                    issues=[
                        {
                            "type": "none",
                            "line": function.start_line,
                            "description": "mocked abstain",
                        }
                    ],
                    needs_more_context=True,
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


def test_f01_inclusive_threshold_helper_retains_identities() -> None:
    original = [
        _make_candidate(symbol="low_sym", risk="low", line=1),
        _make_candidate(symbol="medium_sym", risk="medium", line=2),
        _make_candidate(symbol="high_sym", risk="high", line=3),
    ]
    snapshots = [(c.symbol, c.risk, c.description, c.discovery_method) for c in original]
    low = apply_minimum_risk(original, "low")
    medium = apply_minimum_risk(original, "medium")
    high = apply_minimum_risk(original, "high")
    assert [c.symbol for c in low] == ["low_sym", "medium_sym", "high_sym"]
    assert [c.symbol for c in medium] == ["medium_sym", "high_sym"]
    assert [c.symbol for c in high] == ["high_sym"]
    assert [c.risk for c in low] == ["low", "medium", "high"]
    assert low[0] is original[0]
    assert medium[0] is original[1]
    assert high[0] is original[2]
    assert [(c.symbol, c.risk, c.description, c.discovery_method) for c in original] == snapshots


@pytest.mark.parametrize("value", ["LOW", "severe", "", None, 1, "medium "])
def test_f02_invalid_threshold_fails_closed(value: object) -> None:
    with pytest.raises(CandidateRiskError, match="unsupported minimum risk threshold"):
        require_supported_min_risk(value)
    with pytest.raises(CandidateRiskError, match="unsupported minimum risk threshold"):
        apply_minimum_risk([_make_candidate()], value)


@pytest.mark.parametrize("risk", ["LOW", "severe", "", None, "critical"])
def test_f02_invalid_candidate_risk_fails_closed(risk: object) -> None:
    candidate = _make_candidate()
    object.__setattr__(candidate, "risk", risk)
    with pytest.raises(CandidateRiskError, match="unsupported candidate risk"):
        apply_minimum_risk([candidate], "low")


def test_f02_pipeline_rejects_invalid_threshold_before_publication(
    tmp_path: Path,
) -> None:
    root = _write_root(tmp_path, "invalid", MIXED)
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(CI_ENV),
    )
    with pytest.raises(CandidateRiskError, match="unsupported minimum risk threshold"):
        pipeline.scan(
            root_path=str(root),
            rules_path=str(RULES),
            include_patterns=["**/*.c"],
            exclude_patterns=[],
            min_risk="severe",
            session_dir=str(tmp_path / "session"),
        )
    assert not (tmp_path / "invalid.json").exists()


def test_f03_catalog_and_cast_early_filters_remain(tmp_path: Path) -> None:
    catalog_root = _write_root(tmp_path, "catalog_ir", CATALOG)
    adapter = IRAdapter(str(SCANNER))
    medium = adapter.discover_candidates(
        str(catalog_root),
        str(RULES),
        min_risk="medium",
        include_patterns=["**/*.c"],
        exclude_patterns=[],
    )
    high = adapter.discover_candidates(
        str(catalog_root),
        str(RULES),
        min_risk="high",
        include_patterns=["**/*.c"],
        exclude_patterns=[],
    )
    low = adapter.discover_candidates(
        str(catalog_root),
        str(RULES),
        min_risk="low",
        include_patterns=["**/*.c"],
        exclude_patterns=[],
    )
    assert any(c.symbol == "DWORD" and c.risk == "low" for c in low)
    assert not any(c.symbol == "DWORD" for c in medium)
    assert not any(c.symbol == "DWORD" for c in high)
    assert any(c.symbol == "time" and c.risk == "high" for c in high)

    cast_root = _write_root(tmp_path, "cast_ir", CAST_MEDIUM)
    aliases = {"epoch_t": ["case.c:1: typedef time_t epoch_t;"]}
    cast_kwargs = {
        "include_patterns": ["**/*.c"],
        "exclude_patterns": [],
        "time_functions": ["time"],
        "time_t_aliases": aliases,
    }
    cast_medium = adapter.discover_candidates(
        str(cast_root), str(RULES), min_risk="medium", **cast_kwargs
    )
    cast_high = adapter.discover_candidates(
        str(cast_root), str(RULES), min_risk="high", **cast_kwargs
    )
    medium_casts = [c for c in cast_medium if c.discovery_method == "time_t_cast"]
    high_casts = [c for c in cast_high if c.discovery_method == "time_t_cast"]
    assert any(c.risk == "medium" for c in medium_casts)
    assert not any(c.risk == "medium" for c in high_casts)
    assert any(c.risk == "high" for c in high_casts)

    _, catalog_report = _scan_report(tmp_path, "catalog_scan", CATALOG, min_risk="medium")
    assert not any(row["symbol"] == "DWORD" for row in catalog_report["candidates"])
    _, catalog_low = _scan_report(
        tmp_path, "catalog_scan_low", CATALOG, min_risk="low"
    )
    assert any(row["symbol"] == "DWORD" and row["risk"] == "low" for row in catalog_low["candidates"])


def test_f04_define_and_arithmetic_shared_boundary(tmp_path: Path) -> None:
    adapter = IRAdapter(str(SCANNER))
    define_root = _write_root(tmp_path, "define_ir", DEFINE)
    discovered = adapter.discover_candidates(
        str(define_root),
        str(RULES),
        min_risk="high",
        include_patterns=["**/*.c"],
        exclude_patterns=[],
    )
    assert any(
        c.discovery_method == "define_scanner" and c.risk == "medium" for c in discovered
    )
    _, define_high = _scan_report(tmp_path, "define_scan", DEFINE, min_risk="high")
    assert not any(row["risk"] != "high" for row in define_high["candidates"])
    assert not any(row["discovery_method"] == "define_scanner" and row["risk"] == "medium" for row in define_high["candidates"])
    _, define_medium = _scan_report(tmp_path, "define_medium", DEFINE, min_risk="medium")
    assert any(row["discovery_method"] == "define_scanner" for row in define_medium["candidates"])

    arith_root = _write_root(tmp_path, "arith_ir", ARITHMETIC)
    arith_discovered = adapter.discover_candidates(
        str(arith_root),
        str(RULES),
        min_risk="low",
        include_patterns=["**/*.c"],
        exclude_patterns=[],
    )
    arith = [c for c in arith_discovered if c.discovery_method == "arithmetic_scanner"]
    assert arith
    assert all(c.risk in {"medium", "high"} for c in arith)
    assert not any(c.risk == "low" for c in arith)
    _, arith_low = _scan_report(tmp_path, "arith_low", ARITHMETIC, min_risk="low")
    assert not any(row["risk"] == "low" for row in arith_low["candidates"])
    _, arith_high = _scan_report(tmp_path, "arith_high", ARITHMETIC, min_risk="high")
    assert any(row["risk"] == "high" and row["discovery_method"] == "arithmetic_scanner" for row in arith_high["candidates"])
    assert not any(row["risk"] == "medium" for row in arith_high["candidates"])


def test_f05_local_narrowing_and_issue64_medium_excluded_at_high(
    tmp_path: Path,
) -> None:
    _, narrow_medium = _scan_report(
        tmp_path, "narrow_medium", NARROW_MEDIUM, min_risk="medium", env_config=ENV64
    )
    medium_narrow = [
        row
        for row in narrow_medium["candidates"]
        if row.get("discovery_method") == "time_t_cast" and row["risk"] == "medium"
    ]
    assert medium_narrow
    _, narrow_high = _scan_report(
        tmp_path, "narrow_high", NARROW_MEDIUM, min_risk="high", env_config=ENV64
    )
    assert not any(row["risk"] == "medium" for row in narrow_high["candidates"])
    assert all(row["risk"] == "high" for row in narrow_high["candidates"]) or not narrow_high["candidates"]

    _, issue_medium = _scan_report(
        tmp_path, "issue64_medium", ISSUE64_MEDIUM, min_risk="medium", env_config=ENV64
    )
    medium_issue = [row for row in issue_medium["candidates"] if row["risk"] == "medium"]
    assert medium_issue
    _, issue_high = _scan_report(
        tmp_path, "issue64_high", ISSUE64_MEDIUM, min_risk="high", env_config=ENV64
    )
    assert not any(row["risk"] == "medium" for row in issue_high["candidates"])
    retained_ids = _candidate_ids(issue_high)
    assert retained_ids <= _candidate_ids(issue_medium)


def test_f06_propagation_survives_or_excludes_by_risk(tmp_path: Path) -> None:
    _, high_report = _scan_report(
        tmp_path, "prop_high", PROPAGATION, min_risk="high", env_config=LP64_ENV
    )
    propagated = [
        row
        for row in high_report["candidates"]
        if row.get("discovery_method") == "direct_callee_time_propagation"
        or row.get("propagation_paths")
    ]
    assert any(row["risk"] == "high" for row in high_report["candidates"])
    _assert_reference_integrity(high_report)

    mixed_source = """\
#include <stdint.h>
#include <time.h>
struct stored_event { int32_t unix_seconds; };
static void save_event(struct stored_event *dst, int64_t epoch_seconds)
{
    dst->unix_seconds = (int32_t)epoch_seconds;
}
static void record_current_event(struct stored_event *dst)
{
    time_t now = time(NULL);
    now = now + 2000000;
    save_event(dst, (int64_t)now);
}
"""
    adapter = IRAdapter(str(SCANNER))
    env = json.loads(LP64_ENV.read_text(encoding="utf-8"))
    root = _write_root(tmp_path, "prop_medium_ir", mixed_source)
    discovered = adapter.discover_candidates(
        str(root),
        str(RULES),
        min_risk="low",
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        environment_config=env,
    )
    medium_prop = [
        c
        for c in discovered
        if c.discovery_method == "direct_callee_time_propagation" and c.risk == "medium"
    ]
    _, medium_report = _scan_report(
        tmp_path, "prop_medium", mixed_source, min_risk="medium", env_config=LP64_ENV
    )
    _, high_mixed = _scan_report(
        tmp_path, "prop_mixed_high", mixed_source, min_risk="high", env_config=LP64_ENV
    )
    if medium_prop:
        medium_ids = {
            published_candidate_id(c, str(root)) for c in medium_prop
        }
        assert medium_ids & _candidate_ids(medium_report)
        assert not (medium_ids & _candidate_ids(high_mixed))
    high_prop = [
        row
        for row in high_report["candidates"]
        if row.get("propagation_paths")
    ]
    assert high_prop or propagated
    _assert_reference_integrity(high_mixed)
    _assert_reference_integrity(medium_report)


def test_f07_io_boundary_medium_excluded_at_high(tmp_path: Path) -> None:
    _, formatted_medium = _scan_report(
        tmp_path, "io_fmt_medium", IO_FORMATTED, min_risk="medium"
    )
    formatted = [
        row
        for row in formatted_medium["candidates"]
        if row.get("discovery_method") == "io_boundary"
    ]
    assert formatted
    assert all(row["risk"] == "medium" for row in formatted)
    _, formatted_high = _scan_report(
        tmp_path, "io_fmt_high", IO_FORMATTED, min_risk="high"
    )
    assert not any(row.get("discovery_method") == "io_boundary" for row in formatted_high["candidates"])
    assert any(row["symbol"] == "time" for row in formatted_high["candidates"])

    _, ioctl_medium = _scan_report(
        tmp_path, "ioctl_medium", IO_IOCTL, min_risk="medium"
    )
    ioctl = [
        row
        for row in ioctl_medium["candidates"]
        if row.get("symbol") == "ioctl" and row.get("discovery_method") == "io_boundary"
    ]
    assert ioctl
    assert all(row["risk"] == "medium" for row in ioctl)
    _, ioctl_low = _scan_report(tmp_path, "ioctl_low", IO_IOCTL, min_risk="low")
    assert any(row.get("symbol") == "ioctl" for row in ioctl_low["candidates"])
    _, ioctl_high = _scan_report(tmp_path, "ioctl_high", IO_IOCTL, min_risk="high")
    assert not any(row.get("symbol") == "ioctl" for row in ioctl_high["candidates"])

    _, raw_medium = _scan_report(tmp_path, "raw_medium", IO_RAW, min_risk="medium")
    raw_io = [
        row
        for row in raw_medium["candidates"]
        if row.get("discovery_method") == "io_boundary"
    ]
    if raw_io:
        assert all(row["risk"] == "medium" for row in raw_io)
        _, raw_high = _scan_report(tmp_path, "raw_high", IO_RAW, min_risk="high")
        assert not any(
            row.get("discovery_method") == "io_boundary" for row in raw_high["candidates"]
        )


def test_f08_migration_high_survives_and_medium_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _write_root(tmp_path, "mig", MIXED)
    source = root / "case.c"

    def _controlled_risks(self, candidates, root_path, include_patterns, exclude_patterns):
        return [
            {
                "file": str(source.resolve()),
                "line": 2,
                "symbol": "migration_risk",
                "code": "void mixed_fn(void) {",
                "type": "width_assumption",
                "severity": "high_risk",
                "description": "controlled migration candidate",
                "remediation": "review",
            },
            {
                "file": str(source.resolve()),
                "line": 4,
                "symbol": "arithmetic_+",
                "code": "    now = now + 2000000;",
                "type": "width_assumption",
                "severity": "medium_risk",
                "description": "metadata on medium arithmetic",
                "remediation": "review",
            },
        ]

    monkeypatch.setattr(
        "tacs.core.migration_analyzer.MigrationAnalyzer.analyze_migration_risks",
        _controlled_risks,
    )
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(CI_ENV),
        migration_mode=True,
        migration_from_config_path=str(LP64_ENV),
        migration_to_config_path=str(CI_ENV),
        enable_io_analysis=False,
    )
    results_high = pipeline.scan(
        root_path=str(root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="high",
        session_dir=str(tmp_path / "session_high"),
    )
    out_high = tmp_path / "mig_high.json"
    pipeline.save_results(results_high, str(out_high))
    high_report = _load_report(out_high)
    assert any(
        row.get("discovery_method") == "migration" and row["risk"] == "high"
        for row in high_report["candidates"]
    )
    assert not any(row["risk"] == "medium" for row in high_report["candidates"])
    _assert_reference_integrity(high_report)

    pipeline_medium = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(CI_ENV),
        migration_mode=True,
        migration_from_config_path=str(LP64_ENV),
        migration_to_config_path=str(CI_ENV),
        enable_io_analysis=False,
    )
    results_medium = pipeline_medium.scan(
        root_path=str(root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(tmp_path / "session_medium"),
    )
    out_medium = tmp_path / "mig_medium.json"
    pipeline_medium.save_results(results_medium, str(out_medium))
    medium_report = _load_report(out_medium)
    assert any(row["risk"] == "medium" for row in medium_report["candidates"])
    assert any(row.get("discovery_method") == "migration" for row in medium_report["candidates"])


def test_f09_mixed_risk_function_remains_selected(tmp_path: Path) -> None:
    result, report = _scan_report(tmp_path, "mixed", MIXED, min_risk="high")
    assert any(row["risk"] == "high" for row in report["candidates"])
    assert not any(row["risk"] == "medium" for row in report["candidates"])
    assert report["findings"]
    function_ids = {row.get("function_id") for row in report["candidates"] if row.get("function_id")}
    finding_ids = {row.get("function_id") for row in report["findings"]}
    assert function_ids <= finding_ids or finding_ids
    for row in report["candidates"]:
        if row.get("analysis_coverage") == "grouped":
            assert row.get("function_id")
    _assert_reference_integrity(report)
    assert _published_count(result.stderr or "") == len(report["candidates"])


def test_f10_below_threshold_only_function_is_not_selected(tmp_path: Path) -> None:
    _, medium = _scan_report(tmp_path, "below_medium", BELOW_ONLY, min_risk="medium")
    assert any(row["risk"] == "medium" for row in medium["candidates"])
    assert medium["findings"]
    result, high = _scan_report(tmp_path, "below_high", BELOW_ONLY, min_risk="high")
    assert not any(row["risk"] == "medium" for row in high["candidates"])
    assert not any(
        (row.get("function_id") or "").endswith("below_only")
        or "below_only" in (row.get("function_id") or "")
        for row in high["candidates"]
    )
    assert high["findings"] == []
    assert high["assessments"] == []
    assert "Scan analysis complete: 0 findings" in (result.stderr or "")
    assert _published_count(result.stderr or "") == len(high["candidates"])


def test_f11_grouped_and_ungrouped_are_filtered(tmp_path: Path) -> None:
    _, medium = _scan_report(
        tmp_path, "group_medium", GROUPED_AND_UNGROUPED, min_risk="medium"
    )
    _, high = _scan_report(
        tmp_path, "group_high", GROUPED_AND_UNGROUPED, min_risk="high"
    )
    medium_ungrouped = [
        row for row in medium["candidates"] if row.get("analysis_coverage") == "ungrouped"
    ]
    high_ungrouped = [
        row for row in high["candidates"] if row.get("analysis_coverage") == "ungrouped"
    ]
    assert any(row["symbol"] == "time_t" for row in medium_ungrouped)
    assert any(row["symbol"] == "time_t" for row in high_ungrouped)
    assert not any(row["risk"] == "medium" for row in high["candidates"])
    assert _candidate_ids(high) <= _candidate_ids(medium)


def test_f12_threshold_zero_and_ordinary_zero(tmp_path: Path) -> None:
    result, report = _scan_report(
        tmp_path, "zero_threshold", DEFINES_ONLY, min_risk="high"
    )
    assert report["schema_version"] == PUBLIC_RESULT_SCHEMA_VERSION
    assert report["candidates"] == []
    assert report["findings"] == []
    assert report["meta"]["candidate_summary"]["total"] == 0
    assert report["meta"]["analysis_status"] == "not_requested"
    assert "IR candidate discovery:" in (result.stderr or "")
    assert "Minimum risk high:" in (result.stderr or "")
    assert "Published review candidates: 0" in (result.stderr or "")

    empty_result, empty = _scan_report(tmp_path, "zero_discovery", EMPTY, min_risk="medium")
    assert empty["candidates"] == []
    assert empty["findings"] == []
    assert "IR candidate discovery: 0 candidates" in (empty_result.stderr or "")
    assert "Published review candidates: 0" in (empty_result.stderr or "")


def test_f13_dedupe_and_monotonicity(tmp_path: Path) -> None:
    reports = {}
    for risk in ("low", "medium", "high"):
        _, reports[risk] = _scan_report(
            tmp_path, f"mono_{risk}", MIXED, min_risk=risk
        )
    low_ids = _candidate_ids(reports["low"])
    medium_ids = _candidate_ids(reports["medium"])
    high_ids = _candidate_ids(reports["high"])
    assert high_ids <= medium_ids <= low_ids
    for report in reports.values():
        ids = [row["candidate_id"] for row in report["candidates"]]
        assert len(ids) == len(set(ids))
        for row in report["candidates"]:
            assert row["candidate_id"].endswith(f":{row['risk']}:{row['symbol']}")
    prepared = prepare_candidates(
        [
            _make_candidate(file=str(tmp_path / "dup.c"), symbol="time", risk="high"),
            _make_candidate(file=str(tmp_path / "dup.c"), symbol="time", risk="high"),
        ]
    )
    filtered = apply_minimum_risk(prepared, "high")
    assert len(filtered) == 1
    assert filtered[0].risk == "high"


def test_f14_shared_filter_does_not_precede_later_producers(tmp_path: Path) -> None:
    adapter = IRAdapter(str(SCANNER))
    env = json.loads(LP64_ENV.read_text(encoding="utf-8"))
    root = _write_root(tmp_path, "context_ir", CONTEXT)
    discovered = adapter.discover_candidates(
        str(root),
        str(RULES),
        min_risk="high",
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        environment_config=env,
    )
    assert any(
        c.discovery_method == "arithmetic_scanner" and c.risk == "medium"
        for c in discovered
    )
    assert any(
        c.discovery_method == "direct_callee_time_propagation" or c.propagation_paths
        for c in discovered
    )
    _, high = _scan_report(
        tmp_path, "context_high", CONTEXT, min_risk="high", env_config=LP64_ENV
    )
    assert not any(row["risk"] == "medium" for row in high["candidates"])
    assert any(row["risk"] == "high" for row in high["candidates"])


def test_f15_mocked_llm_selection(tmp_path: Path) -> None:
    mixed_function_id = "case.c@mixed_fn:2-6"
    established_eligible_ids = {
        "case.c:3:0:0:high:time",
        "case.c:3:0:0:high:time_t",
    }
    established_below_threshold_ids = {
        "case.c:4:0:0:medium:arithmetic_+",
    }
    mixed_source_markers = (
        "void mixed_fn(void)",
        "time_t now = time(NULL);",
        "now = now + 2000000;",
    )

    _, mixed_medium = _scan_report(
        tmp_path, "llm_mixed_medium", MIXED, min_risk="medium"
    )
    medium_ids = _candidate_ids(mixed_medium)
    derived_eligible_ids = {
        row["candidate_id"]
        for row in mixed_medium["candidates"]
        if row.get("function_id") == mixed_function_id and row["risk"] == "high"
    }
    derived_below_threshold_ids = {
        row["candidate_id"]
        for row in mixed_medium["candidates"]
        if row.get("function_id") == mixed_function_id and row["risk"] != "high"
    }
    assert derived_eligible_ids == established_eligible_ids
    assert derived_below_threshold_ids == established_below_threshold_ids
    assert established_eligible_ids | established_below_threshold_ids <= medium_ids

    mixed_root = _write_root(tmp_path, "llm_mixed", MIXED)
    mixed_pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(CI_ENV),
        include_no_findings=True,
    )
    mixed_stub = _StubClient()
    mixed_pipeline.function_llm_client = mixed_stub
    mixed_pipeline.llm_type = "stub"
    mixed_results = mixed_pipeline.scan(
        root_path=str(mixed_root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="high",
        session_dir=str(tmp_path / "session_mixed"),
    )
    mixed_out = tmp_path / "llm_mixed.json"
    mixed_pipeline.save_results(mixed_results, str(mixed_out))
    mixed_report = _load_report(mixed_out)

    published = _candidate_ids(mixed_report)
    published_for_function = {
        row["candidate_id"]
        for row in mixed_report["candidates"]
        if row.get("function_id") == mixed_function_id
    }
    assert published_for_function == established_eligible_ids
    assert published == established_eligible_ids
    assert established_below_threshold_ids.isdisjoint(published)

    assert mixed_stub.seen
    submitted_function_ids = {item["function_id"] for item in mixed_stub.seen}
    assert submitted_function_ids == {mixed_function_id}
    for item in mixed_stub.seen:
        assert item["function_id"] == mixed_function_id
        assert item["symbol"] == "mixed_fn"
        assert item["body"]
        for marker in mixed_source_markers:
            assert marker in item["body"]
        submitted_ids = list(item["candidate_ids"] or [])
        assert submitted_ids
        assert set(submitted_ids) == established_eligible_ids
        assert set(submitted_ids) == published_for_function
        assert established_below_threshold_ids.isdisjoint(submitted_ids)

    assert mixed_report["assessments"]
    assert len(mixed_report["assessments"]) == 1
    assessment = mixed_report["assessments"][0]
    assessment_ids = list(assessment.get("candidate_ids") or [])
    assert assessment.get("function_id") == mixed_function_id
    assert assessment_ids
    assert set(assessment_ids) == established_eligible_ids
    assert set(assessment_ids) == published_for_function
    assert established_below_threshold_ids.isdisjoint(assessment_ids)
    assert assessment.get("verdict") == "abstain"
    assert assessment.get("confidence") == 0.91
    _assert_reference_integrity(mixed_report)

    below_root = _write_root(tmp_path, "llm_below", BELOW_ONLY)
    below_pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(CI_ENV),
        include_no_findings=True,
    )
    below_stub = _StubClient()
    below_pipeline.function_llm_client = below_stub
    below_pipeline.llm_type = "stub"
    below_results = below_pipeline.scan(
        root_path=str(below_root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="high",
        session_dir=str(tmp_path / "session_below"),
    )
    below_out = tmp_path / "llm_below.json"
    below_pipeline.save_results(below_results, str(below_out))
    below_report = _load_report(below_out)
    assert below_stub.seen == []
    assert not any(
        "below_only" in (item.get("function_id") or "") for item in below_stub.seen
    )
    assert below_report["assessments"] == []
    assert below_report["findings"] == []
    assert not any(
        "below_only" in (row.get("function_id") or "")
        for row in below_report["candidates"]
    )
    _assert_reference_integrity(below_report)


def test_f16_scan_and_batch_thresholds_match(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "compat", MIXED)
    scan_reports = {}
    for label, min_risk in (
        ("omitted", None),
        ("medium", "medium"),
        ("high", "high"),
        ("low", "low"),
    ):
        out = tmp_path / f"scan_{label}.json"
        result = _scan_cli(root, out, min_risk=min_risk)
        assert result.exit_code == 0, result.stderr
        scan_reports[label] = _load_report(out)
    assert _candidate_ids(scan_reports["omitted"]) == _candidate_ids(scan_reports["medium"])

    for label, min_risk in (
        ("omitted", "medium"),
        ("medium", "medium"),
        ("high", "high"),
        ("low", "low"),
    ):
        per_repo = tmp_path / f"batch_{label}"
        per_repo.mkdir()
        job = brs.RepoScanJob(
            repo_key="sample_repo",
            repo_root=str(root),
            rules_path=str(RULES),
            per_repo_dir=str(per_repo),
            env_config_path=str(CI_ENV),
            include_patterns=["**/*.c", "**/*.h"],
            exclude_patterns=[],
            include_no_findings=False,
            min_risk=min_risk,
            llm="none",
            model="none",
            detect_y2106=False,
            confidence_floor=0.85,
            max_file_size=None,
            request_timeout_sec=30,
            log_level="INFO",
        )
        configure_logging("INFO")
        payload = brs.run_repo_scan(job)
        assert payload
        batch_report = _load_report(per_repo / "findings.json")
        assert _candidate_ids(batch_report) == _candidate_ids(scan_reports[label])
        assert all(
            {"low": 0, "medium": 1, "high": 2}[row["risk"]]
            >= {"low": 0, "medium": 1, "high": 2}[min_risk]
            for row in batch_report["candidates"]
        )


def test_f17_legacy_analysis_uses_eligible_population(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "legacy", MIXED)
    out = tmp_path / "legacy.json"
    result = _scan_cli(
        root, out, min_risk="high", extra=["--no-function-first"]
    )
    assert result.exit_code == 0, result.stderr
    report = _load_report(out)
    assert not any(row["risk"] == "medium" for row in report["candidates"])
    assert any(row["risk"] == "high" for row in report["candidates"])
    assert _published_count(result.stderr or "") == len(report["candidates"])
    published = _candidate_ids(report)
    for assessment in report.get("assessments") or []:
        assert set(assessment.get("candidate_ids") or []) <= published


def test_f18_publication_and_sarif_integrity(tmp_path: Path) -> None:
    reports = {}
    for label, min_risk, source in (
        ("low", "low", MIXED),
        ("medium", "medium", MIXED),
        ("high", "high", MIXED),
        ("zero", "high", DEFINES_ONLY),
    ):
        result, report = _scan_report(
            tmp_path, f"pub_{label}", source, min_risk=min_risk
        )
        reports[label] = report
        assert report["schema_version"] == PUBLIC_RESULT_SCHEMA_VERSION
        assert report["meta"]["candidate_summary"]["total"] == len(report["candidates"])
        assert _published_count(result.stderr or "") == len(report["candidates"])
        _assert_reference_integrity(report)
        for finding in report["findings"]:
            assert finding.get("severity") == "medium"
        src = tmp_path / f"pub_{label}.json"
        digest_before = hashlib.sha256(src.read_bytes()).hexdigest()
        text_out = tmp_path / f"{label}.txt"
        html_out = tmp_path / f"{label}.html"
        sarif_out = tmp_path / f"{label}.sarif"
        runner = CliRunner()
        text = runner.invoke(
            app, ["render", str(src), "--format", "text", "--out", str(text_out)]
        )
        html = runner.invoke(
            app, ["render", str(src), "--format", "html", "--out", str(html_out)]
        )
        sarif = runner.invoke(
            app, ["render", str(src), "--format", "sarif", "--out", str(sarif_out)]
        )
        assert text.exit_code == 0, text.output
        assert html.exit_code == 0, html.output
        assert sarif.exit_code == 0, sarif.output
        digest_after = hashlib.sha256(src.read_bytes()).hexdigest()
        assert digest_before == digest_after
        sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert sarif_doc["version"] == "2.1.0"
        results = sarif_doc["runs"][0]["results"]
        if report["candidates"]:
            fingerprints = [
                item.get("partialFingerprints", {}) for item in results
            ]
            assert fingerprints
            second = tmp_path / f"{label}.again.sarif"
            again = runner.invoke(
                app, ["render", str(src), "--format", "sarif", "--out", str(second)]
            )
            assert again.exit_code == 0, again.output
            assert second.read_text(encoding="utf-8") == sarif_out.read_text(encoding="utf-8")
        else:
            assert results == []


def test_origin_ids_reconcile_against_published_collection(tmp_path: Path) -> None:
    root = tmp_path / "origin"
    root.mkdir()
    source = root / "case.c"
    source.write_text(PROPAGATION, encoding="utf-8")
    retained = _make_candidate(
        file=str(source),
        symbol="cast_from_time_var",
        risk="high",
        line=6,
        discovery_method="direct_callee_time_propagation",
        propagation_paths=[
            PropagationPath(
                kind=PropagationKind.DIRECT_CALLEE_ARGUMENT,
                depth=1,
                origin_candidate_ids=[
                    "case.c:10:0:0:medium:arithmetic_+",
                    "case.c:10:0:0:high:time",
                ],
                caller_function_id="case.c@record_current_event:8-11",
                call_site=PropagationCallSite(file="case.c", line=10, column=5),
                resolution=PropagationResolution(
                    state=CallResolutionState.RESOLVED,
                    basis=CallResolutionBasis.SAME_FILE_STATIC,
                ),
                argument=PropagationArgument(index=1, expression="(int64_t)time(NULL)"),
                callee_function_id="case.c@save_event:4-7",
                parameter=PropagationParameter(
                    index=1, name="epoch_seconds", declared_type="int64_t"
                ),
                time_semantic=TimeSemantic.UNIX_EPOCH_SECONDS,
                propagation_depth=1,
            )
        ],
    )
    origin = _make_candidate(
        file=str(source),
        symbol="time",
        risk="high",
        line=10,
    )
    reconciled = reconcile_published_origin_candidate_ids(
        [retained, origin], str(root)
    )
    origins = reconciled[0].propagation_paths[0].origin_candidate_ids
    assert "case.c:10:0:0:high:time" in origins
    assert "case.c:10:0:0:medium:arithmetic_+" not in origins
    assert reconciled[0].risk == "high"
    assert reconciled[0].symbol == "cast_from_time_var"
