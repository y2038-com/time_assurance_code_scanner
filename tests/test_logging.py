# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for CLI log-level behavior."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from tacs.batch_scan_repos import main as batch_main
from tacs.cli import app
from tacs.core.logging_config import configure_logging, get_logger, resolve_log_level
from tacs.core.status_logger import StatusLogger


@pytest.fixture(autouse=True)
def _scan_from_tmp_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep session artifacts out of the checkout's own results/ tree.

    A standalone scan writes results/scans/<session-id>/ relative to the working
    directory and takes no option to move it, so the working directory is the
    only lever these tests have.
    """
    monkeypatch.chdir(tmp_path)


def test_resolve_log_level_verbose_and_precedence() -> None:
    assert resolve_log_level() == "INFO"
    assert resolve_log_level(verbose=True) == "DEBUG"
    assert resolve_log_level(log_level="warning", verbose=True) == "WARNING"
    assert resolve_log_level(log_level="error") == "ERROR"


def test_configure_logging_no_duplicate_handlers() -> None:
    configure_logging("INFO")
    configure_logging("DEBUG")
    configure_logging("WARNING")
    logger = get_logger("tacs")
    ours = [h for h in logger.handlers if getattr(h, "_tacs_console_handler", False)]
    assert len(ours) == 1


def test_status_logger_respects_warning_level(capsys) -> None:
    configure_logging("WARNING")
    StatusLogger.timestamped_print("info-should-hide")
    StatusLogger.timestamped_warning("warn-should-show")
    StatusLogger.timestamped_error("error-should-show")
    err = capsys.readouterr().err
    assert "info-should-hide" not in err
    assert "warn-should-show" in err
    assert "error-should-show" in err
    assert "WARNING" in err
    assert "ERROR" in err
    # Captured/non-TTY stderr must not contain ANSI color codes
    assert "\033[" not in err


def test_severity_color_formatter_colors_only_levelname() -> None:
    from tacs.core.logging_config import SeverityColorFormatter

    fmt = SeverityColorFormatter(
        fmt="%(levelname)s %(message)s",
        use_color=True,
    )
    warn = logging.LogRecord("tacs", logging.WARNING, __file__, 1, "cfg fallback", (), None)
    err = logging.LogRecord("tacs", logging.ERROR, __file__, 1, "scan failed", (), None)
    info = logging.LogRecord("tacs", logging.INFO, __file__, 1, "ok", (), None)
    warn_out = fmt.format(warn)
    err_out = fmt.format(err)
    info_out = fmt.format(info)
    assert "WARNING" in warn_out
    assert "ERROR" in err_out
    assert warn_out.startswith("\033[33mWARNING\033[0m ")
    assert err_out.startswith("\033[91mERROR\033[0m ")
    assert info_out == "INFO ok"
    assert "\033[" not in info_out


def test_stream_supports_color_respects_no_color(monkeypatch) -> None:
    from tacs.core.logging_config import stream_supports_color

    class _Tty:
        def isatty(self) -> bool:
            return True

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm")
    assert stream_supports_color(_Tty()) is True
    monkeypatch.setenv("NO_COLOR", "1")
    assert stream_supports_color(_Tty()) is False


def test_status_logger_debug_visible_only_at_debug(capsys) -> None:
    configure_logging("INFO")
    StatusLogger.timestamped_debug("debug-hidden")
    assert "debug-hidden" not in capsys.readouterr().err
    configure_logging("DEBUG")
    StatusLogger.timestamped_debug("debug-visible")
    assert "debug-visible" in capsys.readouterr().err


def _write_time_sample(tmp_path: Path, *, with_time_call: bool = True) -> tuple[Path, Path]:
    """Write a small C sample and rules file; return (rules_path, out_path)."""
    src = tmp_path / "t.c"
    if with_time_call:
        src.write_text(
            "#include <time.h>\n"
            "int main(void) {\n"
            "    time_t t = time(NULL);\n"
            "    return (int)t;\n"
            "}\n"
        )
    else:
        src.write_text("int main(void) { return 0; }\n")
    rules = tmp_path / "rules.json"
    rules.write_text(
        json.dumps(
            [
                {
                    "symbol": "time",
                    "risk": "high",
                    "category": "function",
                    "description": "time",
                }
            ]
        )
    )
    return rules, tmp_path / "out.json"


def test_scan_log_level_warning_suppresses_info(tmp_path: Path) -> None:
    rules, out = _write_time_sample(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "scan",
            "--root",
            str(tmp_path),
            "--rules",
            str(rules),
            "--include",
            "*.c",
            "--llm",
            "none",
            "--out",
            str(out),
            "--log-level",
            "WARNING",
        ],
    )
    assert result.exit_code == 0, result.output + (result.stderr or "")
    # Stage banners are INFO and should be absent on stderr at WARNING
    assert "Stage 1:" not in (result.stderr or "")
    assert "Stage 3:" not in (result.stderr or "")
    assert out.exists()


def test_scan_default_info_shows_stages(tmp_path: Path) -> None:
    rules, out = _write_time_sample(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "scan",
            "--root",
            str(tmp_path),
            "--rules",
            str(rules),
            "--include",
            "*.c",
            "--llm",
            "none",
            "--out",
            str(out),
            "--log-level",
            "INFO",
        ],
    )
    assert result.exit_code == 0, result.stderr
    err = result.stderr or ""
    # Operational INFO lines
    assert "Stage 1: Found" in err
    assert "Stage 3: IR candidate discovery" in err
    assert "IR candidate discovery:" in err
    assert "Stage 4: After filtering:" in err
    # Count nouns are pluralized, so match the part that does not vary with N.
    assert "Extracted" in err and "containing candidates" in err
    assert "Scan analysis complete:" in err
    assert "Published review candidates:" in err
    assert "confirmed Y2038 issues" in err
    assert "no model classification because LLM analysis was disabled" in err
    assert "compatibility finding record" in err
    # Singular candidate wording for count==1
    assert "IR candidate discovery: 1 candidate" in err
    assert "After filtering: 1 candidate" in err
    assert "IR candidate discovery: 1 candidates" not in err
    assert "After filtering: 1 candidates" not in err
    assert "Scan complete:" not in err
    assert "Total issues:" not in err
    # Demoted sub-stage / skip chatter must not appear at INFO
    assert "Updating rules with discoveries" not in err
    assert "Added 0 new rules" not in err
    assert "discovered rules to scan session" not in err
    assert "Stage 6: Skipped" not in err
    assert "Stage 7: Skipped" not in err
    assert "Stage 8, Pass 2a: Skipped" not in err
    assert "Stage 8, Pass 2b: Skipped" not in err
    assert "Stage 9: Skipped" not in err
    assert "files with I/O function calls" not in err
    assert "I/O-boundary candidates" not in err
    assert "Functionization - extracting" not in err
    assert "Running function-first analysis" not in err


def test_scan_debug_shows_demoted_skip_details(tmp_path: Path) -> None:
    rules, out = _write_time_sample(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "scan",
            "--root",
            str(tmp_path),
            "--rules",
            str(rules),
            "--include",
            "*.c",
            "--llm",
            "none",
            "--out",
            str(out),
            "--log-level",
            "DEBUG",
        ],
    )
    assert result.exit_code == 0, result.stderr
    err = result.stderr or ""
    assert "DEBUG" in err
    assert "Stage 6: Skipped (migration mode disabled)" in err
    assert "Stage 7: Skipped (LLM disabled)" in err
    assert "Stage 8, Pass 2a: Skipped (LLM disabled)" in err
    assert "Updating rules with discoveries" in err


def test_scan_zero_candidates_uses_clean_wording(tmp_path: Path) -> None:
    rules, out = _write_time_sample(tmp_path, with_time_call=False)
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "scan",
            "--root",
            str(tmp_path),
            "--rules",
            str(rules),
            "--include",
            "*.c",
            "--llm",
            "none",
            "--out",
            str(out),
            "--log-level",
            "INFO",
        ],
    )
    assert result.exit_code == 0, result.stderr
    err = result.stderr or ""
    assert "Scan analysis complete: 0 findings" in err
    assert "Published review candidates: 0" in err
    assert "No Y2038 candidate findings detected" not in err
    assert "no model classification because LLM analysis was disabled" not in err


def test_scan_y2106_breakdown_is_debug_only(tmp_path: Path) -> None:
    rules, out = _write_time_sample(tmp_path)
    runner = CliRunner()
    info = runner.invoke(
        app,
        [
            "scan",
            "--root",
            str(tmp_path),
            "--rules",
            str(rules),
            "--include",
            "*.c",
            "--llm",
            "none",
            "--detect-y2106",
            "--out",
            str(out),
            "--log-level",
            "INFO",
        ],
    )
    assert info.exit_code == 0, info.stderr
    info_err = info.stderr or ""
    assert "Scan analysis complete:" in info_err
    assert "  Y2038:" not in info_err
    assert "  Y2106:" not in info_err
    assert "Total issues:" not in info_err
    assert "\033[" not in info_err

    debug = runner.invoke(
        app,
        [
            "scan",
            "--root",
            str(tmp_path),
            "--rules",
            str(rules),
            "--include",
            "*.c",
            "--llm",
            "none",
            "--detect-y2106",
            "--out",
            str(tmp_path / "out2.json"),
            "--log-level",
            "DEBUG",
        ],
    )
    assert debug.exit_code == 0, debug.stderr
    debug_err = debug.stderr or ""
    # Discovery-only (--llm none): compatibility-finding wording, not function classifications.
    assert "no model classification because LLM analysis was disabled" in debug_err
    assert "Final function classifications:" not in debug_err
    assert "Y2106 (LLM disabled):" in debug_err


def test_format_no_llm_repo_summary_wording() -> None:
    from tacs.batch_scan_repos import _format_no_llm_repo_summary

    assert (
        _format_no_llm_repo_summary("repo_a", {"total_findings": 0, "yes_findings": 0, "abstain_findings": 0})
        == "repo_a: 0 compatibility findings retained"
    )
    assert (
        _format_no_llm_repo_summary(
            "repo_b",
            {"total_findings": 44, "yes_findings": 0, "abstain_findings": 44},
        )
        == (
            "repo_b: 0 confirmed Y2038 issues; "
            "44 compatibility finding records have no model classification "
            "because LLM analysis was disabled"
        )
    )
    # One record takes the singular noun and the verb that agrees with it.
    assert (
        _format_no_llm_repo_summary(
            "repo_c",
            {"total_findings": 1, "yes_findings": 0, "abstain_findings": 1},
        )
        == (
            "repo_c: 0 confirmed Y2038 issues; "
            "1 compatibility finding record has no model classification "
            "because LLM analysis was disabled"
        )
    )


def test_format_llm_repo_summary_separates_verdicts_from_retained() -> None:
    """Dropped "no" findings must not be reported as a "0 no" verdict count."""
    from tacs.batch_scan_repos import _format_llm_repo_summary

    assert (
        _format_llm_repo_summary(
            "github__evalEmpire__y2038__master",
            {"total_findings": 12, "yes_findings": 12, "no_findings": 0, "abstain_findings": 0},
            {"yes": 12, "no": 32, "abstain": 0, "total": 44},
            {"yes": 6, "no": 19, "abstain": 0, "total": 25},
        )
        == (
            "github__evalEmpire__y2038__master: final function classifications: "
            "6 yes, 19 no, 0 abstain; retained finding records: 12"
        )
    )
    assert (
        _format_llm_repo_summary(
            "repo_b",
            {"total_findings": 1, "yes_findings": 1, "no_findings": 0, "abstain_findings": 0},
            {"yes": 1, "no": 3, "abstain": 0, "total": 4},
        )
        == (
            "repo_b: finding classifications: 1 yes, 3 no, 0 abstain; "
            "retained finding records: 1"
        )
    )


def test_format_llm_repo_summary_without_verdict_counts() -> None:
    """Without verdict counts, claim only what the persisted findings support."""
    from tacs.batch_scan_repos import _format_llm_repo_summary

    assert (
        _format_llm_repo_summary(
            "repo_c",
            {"total_findings": 11, "yes_findings": 11, "no_findings": 0, "abstain_findings": 0},
            None,
        )
        == "repo_c: retained finding records: 11"
    )


def _scan_results_pipeline(tmp_path: Path, **kwargs):
    from tacs.core.pipeline import ScanningPipeline

    scanner_path = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "tacs"
        / "python"
        / "y2038scan_fast_json_group.py"
    )
    options = {
        "scanner_path": str(scanner_path),
        "llm_type": "ollama",
        "model": "none",
        "function_first": True,
    }
    options.update(kwargs)
    return ScanningPipeline(**options)


def _finding(issue: str, *, function_id: str | None = None, line: int = 1):
    from tacs.core.schema import Finding, Y2038Issue

    return Finding(
        file="t.c",
        region={"start_line": line, "end_line": line + 1},
        lines=[line],
        symbol="main",
        confidence=0.9,
        reason="test",
        source_snippet="time_t t = time(NULL);",
        y2038_issue=Y2038Issue(issue),
        function_id=function_id,
    )


def _metrics():
    from tacs.core.schema import Metrics

    return Metrics(
        total_files=1,
        total_lines=2,
        total_chars=40,
        total_words=8,
        max_line_length=20,
        avg_line_length=20.0,
        max_file_length=2,
        avg_file_length=2.0,
    )


def test_scan_complete_reports_verdicts_and_retained(tmp_path: Path, capsys) -> None:
    """The final line must not present dropped "no" findings as a "0 no" verdict."""
    from tacs.core.scan_session import ScanSession

    configure_logging("INFO")
    pipeline = _scan_results_pipeline(tmp_path)

    classified = (
        [_finding("yes", function_id=f"t.c@y{i}:1-2", line=i) for i in range(12)]
        + [_finding("no", function_id=f"t.c@n{i}:1-2", line=100 + i) for i in range(32)]
    )
    pipeline.last_classification_counts = pipeline._classification_counts(classified)
    pipeline.last_function_classification_counts = pipeline._function_classification_counts(
        classified
    )
    retained = pipeline._filter_findings_for_output(classified)
    assert len(retained) == 12

    session = ScanSession(root_path=str(tmp_path), output_base=str(tmp_path))
    pipeline._create_scan_results(retained, _metrics(), session, str(tmp_path), "rules.json")

    err = capsys.readouterr().err
    assert "Final function classifications: 12 yes, 32 no, 0 abstain" in err
    assert "Retained finding records: 12" in err
    assert "12 findings (12 yes, 0 no, 0 abstain)" not in err
    assert "Scan complete: 12 yes, 32 no, 0 abstain; 12 findings retained" not in err


def test_scan_complete_retained_is_singular_for_one(tmp_path: Path, capsys) -> None:
    from tacs.core.scan_session import ScanSession

    configure_logging("INFO")
    pipeline = _scan_results_pipeline(tmp_path)

    classified = [
        _finding("yes", function_id="t.c@a:1-2", line=1),
        _finding("no", function_id="t.c@b:3-4", line=3),
        _finding("no", function_id="t.c@c:5-6", line=5),
    ]
    pipeline.last_classification_counts = pipeline._classification_counts(classified)
    pipeline.last_function_classification_counts = pipeline._function_classification_counts(
        classified
    )
    retained = pipeline._filter_findings_for_output(classified)

    session = ScanSession(root_path=str(tmp_path), output_base=str(tmp_path))
    pipeline._create_scan_results(retained, _metrics(), session, str(tmp_path), "rules.json")

    err = capsys.readouterr().err
    assert "Final function classifications: 1 yes, 2 no, 0 abstain" in err
    assert "Retained finding records: 1" in err


def test_scan_complete_distinguishes_function_yes_from_finding_records(
    tmp_path: Path, capsys
) -> None:
    """One function-level yes can expand into multiple retained finding records."""
    from tacs.core.scan_session import ScanSession

    configure_logging("INFO")
    pipeline = _scan_results_pipeline(tmp_path)

    classified = [
        _finding("yes", function_id="t.c@fn:10-20", line=11),
        _finding("yes", function_id="t.c@fn:10-20", line=14),
        _finding("yes", function_id="t.c@fn:10-20", line=17),
        _finding("no", function_id="t.c@safe:30-40", line=31),
    ]
    pipeline.last_classification_counts = pipeline._classification_counts(classified)
    pipeline.last_function_classification_counts = pipeline._function_classification_counts(
        classified
    )
    retained = pipeline._filter_findings_for_output(classified)
    assert pipeline.last_function_classification_counts["yes"] == 1
    assert pipeline.last_classification_counts["yes"] == 3
    assert len(retained) == 3

    session = ScanSession(root_path=str(tmp_path), output_base=str(tmp_path))
    pipeline._create_scan_results(retained, _metrics(), session, str(tmp_path), "rules.json")

    err = capsys.readouterr().err
    assert "Final function classifications: 1 yes, 1 no, 0 abstain" in err
    assert "Retained finding records: 3" in err
    # Must not look like function-yes grew from 1 to 3 on the same line.
    assert "Scan complete: 3 yes" not in err


def test_session_summary_separates_classified_and_retained(
    tmp_path: Path,
) -> None:
    """The persisted summary must show function verdicts as well as retained records."""
    from tacs.core.scan_session import ScanSession

    configure_logging("ERROR")
    pipeline = _scan_results_pipeline(tmp_path)

    classified = [
        _finding("yes", function_id="t.c@a:1-2", line=1),
        _finding("yes", function_id="t.c@b:3-4", line=3),
        _finding("no", function_id="t.c@c:5-6", line=5),
        _finding("no", function_id="t.c@d:7-8", line=7),
        _finding("no", function_id="t.c@e:9-10", line=9),
        _finding("no", function_id="t.c@f:11-12", line=11),
        _finding("no", function_id="t.c@g:13-14", line=13),
    ]
    pipeline.last_classification_counts = pipeline._classification_counts(classified)
    pipeline.last_function_classification_counts = pipeline._function_classification_counts(
        classified
    )
    retained = pipeline._filter_findings_for_output(classified)

    session = ScanSession(root_path=str(tmp_path), output_base=str(tmp_path))
    pipeline._create_scan_results(retained, _metrics(), session, str(tmp_path), "rules.json")

    summary = (session.findings_dir / "summary.txt").read_text(encoding="utf-8")
    assert "- Final function classifications: 2 yes, 5 no, 0 abstain" in summary
    assert "- Retained finding records: 2" in summary


def test_session_summary_no_llm_uses_candidate_wording(
    tmp_path: Path,
) -> None:
    """When LLM did not run, summary.txt must not imply abstain classifications."""
    from tacs.core.scan_session import ScanSession

    configure_logging("ERROR")
    pipeline = _scan_results_pipeline(tmp_path, llm_type="none", model="none")

    findings = [
        _finding("abstain", function_id="t.c@a:1-2", line=1),
        _finding("abstain", function_id="t.c@b:3-4", line=3),
    ]
    pipeline.last_classification_counts = pipeline._classification_counts(findings)
    pipeline.last_function_classification_counts = pipeline._function_classification_counts(
        findings
    )

    session = ScanSession(root_path=str(tmp_path), output_base=str(tmp_path))
    session._legacy_pipeline_info = {
        "candidates_count": 40,
        "filtered_candidates_count": 40,
    }
    pipeline._create_scan_results(findings, _metrics(), session, str(tmp_path), "rules.json")

    summary = (session.findings_dir / "summary.txt").read_text(encoding="utf-8")
    assert "- Candidate findings retained: 2 (LLM disabled)" in summary
    assert "- IR candidate discovery: 40" in summary
    assert "- After structural filter: 40" in summary
    assert "Final function classifications" not in summary
    assert "Retained finding records" not in summary
    assert "0 yes" not in summary
    assert "abstain" not in summary.lower()
    assert "Stage S1, Pass P1 survivors" not in summary
    assert "Stage S1, Pass P1 dropped" not in summary


def test_session_summary_llm_enabled_keeps_classification_wording(
    tmp_path: Path,
) -> None:
    """LLM-enabled runs keep function classifications distinct from retained records."""
    from tacs.core.scan_session import ScanSession

    configure_logging("ERROR")
    pipeline = _scan_results_pipeline(tmp_path)

    classified = [
        _finding("yes", function_id="t.c@a:1-2", line=1),
        _finding("yes", function_id="t.c@b:3-4", line=3),
        _finding("no", function_id="t.c@c:5-6", line=5),
        _finding("no", function_id="t.c@d:7-8", line=7),
        _finding("no", function_id="t.c@e:9-10", line=9),
        _finding("no", function_id="t.c@f:11-12", line=11),
        _finding("no", function_id="t.c@g:13-14", line=13),
    ]
    pipeline.last_classification_counts = pipeline._classification_counts(classified)
    pipeline.last_function_classification_counts = pipeline._function_classification_counts(
        classified
    )
    retained = pipeline._filter_findings_for_output(classified)

    session = ScanSession(root_path=str(tmp_path), output_base=str(tmp_path))
    pipeline._create_scan_results(retained, _metrics(), session, str(tmp_path), "rules.json")

    summary = (session.findings_dir / "summary.txt").read_text(encoding="utf-8")
    assert "- Final function classifications: 2 yes, 5 no, 0 abstain" in summary
    assert "- Retained finding records: 2" in summary
    assert "Candidate findings retained" not in summary
    assert "(LLM disabled)" not in summary


def test_scan_debug_shows_debug_lines(tmp_path: Path) -> None:
    rules, out = _write_time_sample(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "scan",
            "--root",
            str(tmp_path),
            "--rules",
            str(rules),
            "--include",
            "*.c",
            "--llm",
            "none",
            "--out",
            str(out),
            "--log-level",
            "DEBUG",
        ],
    )
    assert result.exit_code == 0, result.stderr
    assert "DEBUG" in (result.stderr or "")


def test_detect_json_stdout_clean_with_diagnostics(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["detect", str(tmp_path), "--format", "json", "--log-level", "INFO"],
    )
    assert result.exit_code == 0, result.stderr or result.output
    payload = json.loads(result.stdout)
    assert isinstance(payload, dict)
    err = result.stderr or ""
    assert "WARNING" in err or "experimental" in err.lower()
    assert "WARNING" not in result.stdout
    assert not result.stdout.lstrip().startswith("20")
    assert "\033[" not in result.stdout
    assert "\033[" not in err


def test_detect_error_level_suppresses_experimental_warning(tmp_path: Path) -> None:
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["detect", str(tmp_path), "--format", "json", "--log-level", "ERROR"],
    )
    err = result.stderr or ""
    assert "experimental" not in err.lower()


def test_repos_verbose_enables_debug_in_summary(tmp_path: Path) -> None:
    repos = tmp_path / "repos.jsonl"
    repos.write_text("", encoding="utf-8")
    out = tmp_path / "out"
    code = batch_main(
        [
            "--repos-file",
            str(repos),
            "--out-dir",
            str(out),
            "--dry-run",
            "--limit",
            "0",
            "--verbose",
        ]
    )
    assert code == 0
    summary = json.loads(next(out.glob("*/summary.json")).read_text())
    assert summary["args"]["log_level"] == "DEBUG"


def test_repos_log_level_overrides_verbose(tmp_path: Path) -> None:
    repos = tmp_path / "repos.jsonl"
    repos.write_text("", encoding="utf-8")
    out = tmp_path / "out"
    code = batch_main(
        [
            "--repos-file",
            str(repos),
            "--out-dir",
            str(out),
            "--dry-run",
            "--limit",
            "0",
            "--verbose",
            "--log-level",
            "WARNING",
        ]
    )
    assert code == 0
    summary = json.loads(next(out.glob("*/summary.json")).read_text())
    assert summary["args"]["log_level"] == "WARNING"


def test_status_logger_always_ignores_log_level(capsys) -> None:
    configure_logging("ERROR")
    StatusLogger.always("[1/2] owner/repo @ master — https://example.com/owner/repo")
    err = capsys.readouterr().err
    assert "[1/2] owner/repo @ master" in err
    assert "https://example.com/owner/repo" in err
    # Timestamped, but not a leveled log record
    assert err.lstrip()[:4].isdigit()
    assert " ERROR " not in err
    assert " INFO " not in err


def test_discovery_prints_respect_warning_threshold(capsys) -> None:
    """Define/arithmetic/alias discovery chatter must not bypass --log-level WARNING."""
    from tacs.core.arithmetic_scanner import ArithmeticMatch, ArithmeticScanner
    from tacs.core.define_scanner import DefineMatch, DefineScanner

    configure_logging("WARNING")
    DefineScanner().print_discovered_defines(
        [
            DefineMatch(
                macro_name="CHEAT_DAYS",
                macro_value="(1199145600 / 24 / 60 / 60)",
                file_path="x.c",
                line_number=1,
                full_line="#define CHEAT_DAYS ...",
                subcheck_type="time_constant",
                confidence=0.9,
                needs_followup_scan=False,
            )
        ]
    )
    ArithmeticScanner().print_discovered_arithmetic(
        [
            ArithmeticMatch(
                operation="+",
                file_path="x.c",
                line_number=1,
                full_line="t + 1",
                time_t_var="t",
                operand="1",
                confidence=0.8,
                risk_level="medium",
            )
        ]
    )
    err = capsys.readouterr().err
    assert "time_constant" not in err
    assert "CHEAT_DAYS" not in err
    assert "Discovered" not in err
    assert "Medium risk" not in err
    assert "arithmetic" not in err.lower()


def test_discovery_prints_visible_and_timestamped_at_debug(capsys) -> None:
    from tacs.core.arithmetic_scanner import ArithmeticMatch, ArithmeticScanner
    from tacs.core.define_scanner import DefineMatch, DefineScanner

    configure_logging("DEBUG")
    DefineScanner().print_discovered_defines(
        [
            DefineMatch(
                macro_name="MAX_EPOLL_TIMEOUT_MSEC",
                macro_value="(35*60*1000)",
                file_path="x.c",
                line_number=1,
                full_line="#define MAX_EPOLL_TIMEOUT_MSEC ...",
                subcheck_type="time_constant",
                confidence=0.9,
                needs_followup_scan=False,
            )
        ]
    )
    ArithmeticScanner().print_discovered_arithmetic(
        [
            ArithmeticMatch(
                operation="+",
                file_path="x.c",
                line_number=1,
                full_line="t + 1",
                time_t_var="t",
                operand="1",
                confidence=0.8,
                risk_level="medium",
            )
        ]
    )
    err = capsys.readouterr().err
    assert "time_constant" in err
    assert "MAX_EPOLL_TIMEOUT_MSEC" in err
    assert "Discovered" in err
    assert "Medium risk" in err
    for line in err.strip().splitlines():
        if "time_constant" in line or "Discovered" in line or "Medium risk" in line:
            assert line.lstrip()[:4].isdigit(), f"untimestamped: {line!r}"
            assert " DEBUG " in line


def test_repos_headers_visible_at_warning_and_error(tmp_path: Path, capsys) -> None:
    repos = tmp_path / "repos.jsonl"
    repos.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "repo_url": "https://github.com/evalEmpire/y2038",
                        "ref": "master",
                        "name": "y2038",
                    }
                ),
                json.dumps(
                    {
                        "repo_url": "https://github.com/example/other",
                        "ref": "main",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    for level in ("WARNING", "ERROR"):
        code = batch_main(
            [
                "--repos-file",
                str(repos),
                "--out-dir",
                str(out / level.lower()),
                "--dry-run",
                "--log-level",
                level,
            ]
        )
        assert code == 0
        err = capsys.readouterr().err
        assert "[1/2] evalEmpire/y2038 @ master" in err
        assert "https://github.com/evalEmpire/y2038" in err
        assert "[2/2] example/other @ main" in err
        # Headers are timestamped
        header_lines = [ln for ln in err.splitlines() if "[1/2]" in ln or "[2/2]" in ln]
        assert len(header_lines) == 2
        for ln in header_lines:
            assert ln.lstrip()[:4].isdigit()
        # Ordinary batch INFO chatter suppressed
        assert "starting batch run" not in err


def test_repos_warning_suppresses_info_chatter(tmp_path: Path, capsys) -> None:
    repos = tmp_path / "repos.jsonl"
    repos.write_text(
        json.dumps({"repo_url": "https://github.com/acme/demo", "ref": "v1"}) + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    code = batch_main(
        [
            "--repos-file",
            str(repos),
            "--out-dir",
            str(out),
            "--dry-run",
            "--log-level",
            "WARNING",
        ]
    )
    assert code == 0
    err = capsys.readouterr().err
    assert "[1/1] acme/demo @ v1" in err
    assert "starting batch run" not in err
    assert " INFO " not in err
    assert " DEBUG " not in err


def test_repos_batch_start_uses_singular_repo_for_one(
    tmp_path: Path, capsys
) -> None:
    """INFO batch-start line: 1 repo (singular), N!=1 repos (plural)."""
    one = tmp_path / "one.jsonl"
    one.write_text(
        json.dumps({"repo_url": "https://github.com/acme/demo", "ref": "v1"}) + "\n",
        encoding="utf-8",
    )
    two = tmp_path / "two.jsonl"
    two.write_text(
        "\n".join(
            [
                json.dumps({"repo_url": "https://github.com/acme/one", "ref": "main"}),
                json.dumps({"repo_url": "https://github.com/acme/two", "ref": "main"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"

    assert (
        batch_main(
            [
                "--repos-file",
                str(one),
                "--out-dir",
                str(out / "one"),
                "--dry-run",
                "--log-level",
                "INFO",
            ]
        )
        == 0
    )
    err_one = capsys.readouterr().err
    assert "with 1 repo" in err_one
    assert "with 1 repos" not in err_one

    assert (
        batch_main(
            [
                "--repos-file",
                str(two),
                "--out-dir",
                str(out / "two"),
                "--dry-run",
                "--log-level",
                "INFO",
            ]
        )
        == 0
    )
    err_two = capsys.readouterr().err
    assert "with 2 repos" in err_two


def test_repos_header_omits_default_when_ref_unspecified(tmp_path: Path, capsys) -> None:
    """Unspecified ref must not render as '@ default' in the always-visible header."""
    repos = tmp_path / "repos.jsonl"
    repos.write_text(
        json.dumps({"repo_url": "https://github.com/evalEmpire/y2038.git"}) + "\n",
        encoding="utf-8",
    )
    out = tmp_path / "out"
    code = batch_main(
        [
            "--repos-file",
            str(repos),
            "--out-dir",
            str(out),
            "--dry-run",
            "--log-level",
            "WARNING",
        ]
    )
    assert code == 0
    err = capsys.readouterr().err
    assert "[1/1] evalEmpire/y2038 — https://github.com/evalEmpire/y2038.git" in err
    assert "@ default" not in err
    assert " @ " not in err.split("[1/1]", 1)[1].split("—", 1)[0]


def test_config_override_skips_autodetect() -> None:
    """Valid config_override must not call detect_fn or emit the experimental warning."""
    from tacs.batch_scan_repos import _resolve_effective_config

    called = {"n": 0}

    def _fake_detect(*_a, **_k):
        called["n"] += 1
        return {"experimental": True, "overall_confidence": 0.99}

    configure_logging("INFO")
    log = logging.getLogger("tacs.batch_scan_repos")
    with patch.object(log, "warning") as warn:
        effective, source, reason, payload = _resolve_effective_config(
            explicit_config_id="ilp32_signed_32bit",
            repo_dir=Path("."),
            fallback_config_id="ilp32_signed_32bit",
            config_min_confidence=0.7,
            detect_fn=_fake_detect,
        )
    assert called["n"] == 0
    warn.assert_not_called()
    assert source == "explicit"
    assert effective == "ilp32_signed_32bit"
    assert payload.get("skipped") is True
    assert "override" in reason

    with patch.object(log, "warning") as warn:
        _resolve_effective_config(
            explicit_config_id=None,
            repo_dir=Path("."),
            fallback_config_id="ilp32_signed_32bit",
            config_min_confidence=0.7,
            detect_fn=_fake_detect,
        )
    assert called["n"] == 1
    warn.assert_called()
