# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Issue #68 console candidate-count and publication-wording regressions."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

import tacs.batch_repo_scan as brs
from tacs.cli import app
from tacs.core.candidate_utils import prepare_candidates
from tacs.core.function_schemas import FunctionAnalysis, Y2038Summary
from tacs.core.logging_config import configure_logging
from tacs.core.pipeline import ScanningPipeline
from tacs.core.schema import Candidate, TimeIssueType

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "src" / "tacs" / "rules" / "y2038_sample_rules.json"
CI_ENV = REPO / "configs" / "ci.ilp32_signed_32bit.env_config.json"
ENV64 = REPO / "tests" / "patterns" / "env_configs" / "ilp32_signed_64bit.json"
SCANNER = REPO / "src" / "tacs" / "python" / "y2038scan_fast_json_group.py"

ORDINARY = """\
#include <stdint.h>
#include <time.h>
int32_t store_unix(void) {
    time_t now = time(NULL);
    return (int32_t)now;
}
"""

IO_IOCTL = """\
#include <stdint.h>
#include <stdio.h>
#include <time.h>
int ioctl(int fd, unsigned long request, ...);
void emit_stamp(void) {
    time_t t = time(NULL);
    printf("%d", t);
    ioctl(0, 1, &t);
}
"""

EMPTY = """\
int add_ints(int left, int right) {
    return left + right;
}
"""

LOW_RISK = """\
long stamp;
int store(void) {
    time_t now = time(NULL);
    return (int)now;
}
"""

GROUPED_AND_UNGROUPED = """\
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

UNGROUPED_ONLY = """\
#include <time.h>
time_t global_stamp;
"""


@pytest.fixture(autouse=True)
def _scan_from_tmp_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


def _write_root(tmp_path: Path, name: str, source: str) -> Path:
    root = tmp_path / name
    root.mkdir()
    (root / "case.c").write_text(source, encoding="utf-8")
    return root


def _scan_cli(
    root: Path,
    out: Path,
    *,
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
        "--min-risk",
        "medium",
        "--out",
        str(out),
        "--log-level",
        "INFO",
    ]
    if extra:
        args.extend(extra)
    return CliRunner().invoke(app, args)


def _load_report(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _published_count(stderr: str) -> int:
    lines = [
        line for line in stderr.splitlines() if "Published review candidates:" in line
    ]
    assert len(lines) == 1, stderr
    return int(lines[0].rsplit(":", 1)[1].strip())


def _ir_count(stderr: str) -> int:
    lines = [line for line in stderr.splitlines() if "IR candidate discovery:" in line]
    assert lines, stderr
    token = lines[-1].split("IR candidate discovery:", 1)[1].strip().split()[0]
    return int(token)


def test_f01_ordinary_discovery_publishes_canonical_total(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "ordinary", ORDINARY)
    out = tmp_path / "findings.json"
    result = _scan_cli(root, out)
    assert result.exit_code == 0, result.stderr
    err = result.stderr or ""
    payload = _load_report(out)
    assert "IR candidate discovery:" in err
    assert "Found " not in err or "Stage 1: Found" in err
    assert _published_count(err) == len(payload["candidates"])
    assert _published_count(err) == payload["meta"]["candidate_summary"]["total"]
    assert _ir_count(err) == len(payload["candidates"])
    assert "Scan analysis complete:" in err
    assert err.index("Results saved to:") < err.index("Published review candidates:")


def test_f02_io_boundary_additions_are_in_published_total(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "io", IO_IOCTL)
    out = tmp_path / "findings.json"
    result = _scan_cli(root, out)
    assert result.exit_code == 0, result.stderr
    err = result.stderr or ""
    payload = _load_report(out)
    io_count = sum(
        1 for row in payload["candidates"] if row["discovery_method"] == "io_boundary"
    )
    assert io_count >= 1
    assert _ir_count(err) == len(payload["candidates"]) - io_count
    assert _published_count(err) == len(payload["candidates"])
    assert _published_count(err) == payload["meta"]["candidate_summary"]["total"]
    assert any(row["symbol"] == "ioctl" for row in payload["candidates"])


def test_f03_disabled_io_analysis_can_match_intermediate_total(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "io", IO_IOCTL)
    out = tmp_path / "findings.json"
    result = _scan_cli(root, out, extra=["--no-io-analysis"])
    assert result.exit_code == 0, result.stderr
    err = result.stderr or ""
    payload = _load_report(out)
    assert all(row["discovery_method"] != "io_boundary" for row in payload["candidates"])
    assert _ir_count(err) == _published_count(err) == len(payload["candidates"])


def test_f04_zero_candidate_scan_publishes_zero(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "empty", EMPTY)
    out = tmp_path / "findings.json"
    result = _scan_cli(root, out)
    assert result.exit_code == 0, result.stderr
    err = result.stderr or ""
    payload = _load_report(out)
    assert payload["candidates"] == []
    assert payload["findings"] == []
    assert payload["assessments"] == []
    assert "IR candidate discovery: 0 candidates" in err
    assert "Scan analysis complete: 0 findings" in err
    assert "Published review candidates: 0" in err
    assert "No Y2038 candidate findings detected" not in err


def test_f05_published_count_matches_filtered_canonical_set(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "risk", LOW_RISK)
    medium_out = tmp_path / "medium.json"
    low_out = tmp_path / "low.json"
    medium = _scan_cli(root, medium_out)
    low = _scan_cli(root, low_out, extra=["--min-risk", "low"])
    assert medium.exit_code == 0, medium.stderr
    assert low.exit_code == 0, low.stderr
    medium_report = _load_report(medium_out)
    low_report = _load_report(low_out)
    assert _published_count(medium.stderr or "") == len(medium_report["candidates"])
    assert _published_count(low.stderr or "") == len(low_report["candidates"])
    assert len(low_report["candidates"]) >= len(medium_report["candidates"])
    medium_ids = {row["candidate_id"] for row in medium_report["candidates"]}
    low_ids = {row["candidate_id"] for row in low_report["candidates"]}
    assert medium_ids <= low_ids


def test_f06_published_count_matches_deduplicated_identities(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "alias").mkdir(parents=True)
    (root / "src" / "case.c").write_text(ORDINARY, encoding="utf-8")
    (root / "alias" / "case.c").symlink_to(Path("../src/case.c"))
    out = tmp_path / "findings.json"
    result = _scan_cli(root, out)
    assert result.exit_code == 0, result.stderr
    payload = _load_report(out)
    ids = [row["candidate_id"] for row in payload["candidates"]]
    assert ids
    assert len(ids) == len(set(ids))
    assert _published_count(result.stderr or "") == len(ids)

    duplicate = Candidate(
        file=str(root / "src" / "case.c"),
        line=4,
        symbol="time",
        one_line_snippet="    time_t now = time(NULL);",
        risk="high",
        description="dup",
    )
    prepared = prepare_candidates([duplicate, duplicate])
    assert len(prepared) == 1


def test_f07_published_count_includes_grouped_and_ungrouped(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "mixed", GROUPED_AND_UNGROUPED)
    out = tmp_path / "findings.json"
    result = _scan_cli(root, out)
    assert result.exit_code == 0, result.stderr
    payload = _load_report(out)
    summary = payload["meta"]["candidate_summary"]
    assert summary["ungrouped"] >= 1
    assert summary["grouped"] >= 1
    assert _published_count(result.stderr or "") == summary["total"]
    assert summary["total"] != summary["functions_with_candidates"]
    assert summary["total"] != summary["findings"]

    ungrouped_root = _write_root(tmp_path, "ungrouped", UNGROUPED_ONLY)
    ungrouped_out = tmp_path / "ungrouped.json"
    ungrouped = _scan_cli(ungrouped_root, ungrouped_out)
    assert ungrouped.exit_code == 0, ungrouped.stderr
    ungrouped_report = _load_report(ungrouped_out)
    ungrouped_err = ungrouped.stderr or ""
    assert ungrouped_report["candidates"]
    assert ungrouped_report["findings"] == []
    assert ungrouped_report["meta"]["candidate_summary"]["ungrouped"] == len(
        ungrouped_report["candidates"]
    )
    assert "Scan analysis complete: 0 findings" in ungrouped_err
    assert _published_count(ungrouped_err) == len(ungrouped_report["candidates"])
    assert _published_count(ungrouped_err) > 0
    assert "Published review candidates: 0" not in ungrouped_err


def test_f08_publication_failure_omits_published_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _write_root(tmp_path, "ordinary", ORDINARY)

    invalid_env = tmp_path / "bad.json"
    invalid_env.write_text("{}", encoding="utf-8")
    invalid = _scan_cli(root, tmp_path / "invalid.json", env_config=invalid_env)
    assert invalid.exit_code == 1
    invalid_err = invalid.stderr or ""
    assert "Published review candidates:" not in invalid_err
    assert "Results saved to:" not in invalid_err

    missing = _scan_cli(root, tmp_path / "missing" / "findings.json")
    assert missing.exit_code == 1
    missing_err = missing.stderr or ""
    assert "Scan analysis complete:" in missing_err
    assert "Published review candidates:" not in missing_err
    assert "Results saved to:" not in missing_err
    assert "Scan failed:" in missing_err

    directory_out = tmp_path / "as_dir.json"
    directory_out.mkdir()
    as_dir = _scan_cli(root, directory_out)
    assert as_dir.exit_code == 1
    as_dir_err = as_dir.stderr or ""
    assert "Published review candidates:" not in as_dir_err
    assert "Results saved to:" not in as_dir_err
    assert directory_out.is_dir()

    previous = tmp_path / "previous.json"
    previous.write_bytes(b'{"previous": "valid report"}\n')
    from tacs.core import report_writer

    def _boom(*_args, **_kwargs):
        raise RuntimeError("injected publication failure")

    monkeypatch.setattr(report_writer, "os", report_writer.os)
    monkeypatch.setattr(report_writer.os, "replace", _boom)
    failed = _scan_cli(root, previous)
    assert failed.exit_code == 1
    failed_err = failed.stderr or ""
    assert "Published review candidates:" not in failed_err
    assert "Results saved to:" not in failed_err
    assert previous.read_bytes() == b'{"previous": "valid report"}\n'


def _batch_job(repo: Path, per_repo: Path) -> brs.RepoScanJob:
    per_repo.mkdir(parents=True)
    return brs.RepoScanJob(
        repo_key="sample_repo",
        repo_root=str(repo),
        rules_path=str(RULES),
        per_repo_dir=str(per_repo),
        env_config_path=str(CI_ENV),
        include_patterns=["**/*.c", "**/*.h"],
        exclude_patterns=[],
        include_no_findings=False,
        min_risk="medium",
        llm="none",
        model="none",
        detect_y2106=False,
        confidence_floor=0.85,
        max_file_size=None,
        request_timeout_sec=30,
        log_level="INFO",
    )


def test_f09_batch_publishes_count_only_after_final_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    repo = _write_root(tmp_path, "batch_src", ORDINARY)
    per_repo = tmp_path / "per_repo"
    job = _batch_job(repo, per_repo)
    configure_logging("INFO")
    with caplog.at_level("INFO"):
        payload = brs.run_repo_scan(job)
    report = _load_report(per_repo / "findings.json")
    messages = [record.getMessage() for record in caplog.records]
    published = [
        message
        for message in messages
        if message == f"sample_repo: Published review candidates: {len(report['candidates'])}"
    ]
    assert len(published) == 1
    assert payload["findings_summary"]["total_findings"] == len(report["findings"])
    assert not (per_repo / brs.STAGED_FINDINGS_NAME).exists()

    failed_repo = _write_root(tmp_path, "batch_fail", ORDINARY)
    failed_dir = tmp_path / "per_repo_fail"
    failed_job = _batch_job(failed_repo, failed_dir)

    real_replace = os.replace

    def _fail_final_replace(src, dst):
        if Path(dst).name == "findings.json":
            raise OSError("injected batch replace failure")
        return real_replace(src, dst)

    monkeypatch.setattr(brs.os, "replace", _fail_final_replace)
    caplog.clear()
    with pytest.raises(OSError, match="injected batch replace failure"):
        brs.run_repo_scan(failed_job)
    failed_messages = [record.getMessage() for record in caplog.records]
    assert not any("Published review candidates:" in message for message in failed_messages)
    assert not (failed_dir / "findings.json").exists()


def test_batch_ungrouped_candidates_with_zero_findings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    repo = _write_root(tmp_path, "ungrouped_batch", UNGROUPED_ONLY)
    per_repo = tmp_path / "sample_repo"
    job = _batch_job(repo, per_repo)
    configure_logging("INFO")
    with caplog.at_level("INFO"):
        payload = brs.run_repo_scan(job)
    report = _load_report(per_repo / "findings.json")
    messages = [record.getMessage() for record in caplog.records]
    candidate_total = len(report["candidates"])
    assert candidate_total > 0
    assert report["findings"] == []
    assert report["meta"]["candidate_summary"]["ungrouped"] == candidate_total
    assert payload["findings_summary"]["total_findings"] == 0
    assert messages.count(f"sample_repo: Published review candidates: {candidate_total}") == 1
    assert "sample_repo: 0 compatibility findings retained" in messages
    assert not any("Published review candidates: 0" in message for message in messages)
    assert not any("No Y2038 candidate findings detected" in message for message in messages)

    failed_repo = _write_root(tmp_path, "ungrouped_fail", UNGROUPED_ONLY)
    failed_dir = tmp_path / "sample_repo_fail"
    failed_job = _batch_job(failed_repo, failed_dir)
    real_replace = os.replace

    def _fail_final_replace(src, dst):
        if Path(dst).name == "findings.json":
            raise OSError("injected batch replace failure")
        return real_replace(src, dst)

    monkeypatch.setattr(brs.os, "replace", _fail_final_replace)
    caplog.clear()
    with pytest.raises(OSError, match="injected batch replace failure"):
        brs.run_repo_scan(failed_job)
    failed_messages = [record.getMessage() for record in caplog.records]
    assert not any("Published review candidates:" in message for message in failed_messages)
    assert not any("0 compatibility findings retained" in message for message in failed_messages)
    assert not (failed_dir / "findings.json").exists()


class _StubClient:
    def __init__(self) -> None:
        self.llm_type = "stub"
        self.model = "stub"
        self.detect_y2106 = True

    def _analysis(self, function_batch):
        out = []
        for function in function_batch.functions:
            verdict = "yes" if function.symbol == "unsigned_unix" else "no"
            issue_type = "y2106" if verdict == "yes" else "none"
            line = (
                function.candidate_lines[0]
                if function.candidate_lines
                else function.start_line
            )
            issues = []
            if verdict == "yes":
                issues = [
                    {
                        "type": issue_type,
                        "line": line,
                        "description": f"mocked {function.symbol}",
                    }
                ]
            out.append(
                FunctionAnalysis(
                    function_id=function.function_id,
                    y2038_summary=Y2038Summary.NO,
                    y2106_summary=Y2038Summary.YES if verdict == "yes" else Y2038Summary.NO,
                    issue_type=TimeIssueType.Y2106 if verdict == "yes" else TimeIssueType.NONE,
                    confidence=0.91,
                    issues=issues,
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


def test_f10_mocked_llm_keeps_candidate_counts_independent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "llm_src"
    root.mkdir()
    (root / "case.c").write_text(
        """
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
""",
        encoding="utf-8",
    )
    configure_logging("INFO")
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=str(ENV64),
        detect_y2106=True,
        include_no_findings=True,
    )
    pipeline.function_llm_client = _StubClient()
    pipeline.llm_type = "stub"
    results = pipeline.scan(
        root_path=str(root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(tmp_path / "session"),
    )
    err = capsys.readouterr().err
    out = tmp_path / "findings.json"
    pipeline.save_results(results, str(out))
    payload = _load_report(out)
    assert _ir_count(err) == len(payload["candidates"])
    assert len(payload["candidates"]) != len(payload["findings"])
    assert len(payload["assessments"]) != len(payload["candidates"])
    assert payload["meta"]["analysis_status"] == "complete"
    assert "Published review candidates:" not in err


def test_f11_analysis_completion_is_not_publication(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "ordinary", ORDINARY)
    out = tmp_path / "missing" / "findings.json"
    result = _scan_cli(root, out)
    assert result.exit_code == 1
    err = result.stderr or ""
    assert "Scan analysis complete:" in err
    assert "Published review candidates:" not in err
    assert "Results saved to:" not in err
    zero = _scan_cli(_write_root(tmp_path, "empty", EMPTY), tmp_path / "zero.json")
    assert zero.exit_code == 0, zero.stderr
    zero_err = zero.stderr or ""
    assert "Scan analysis complete: 0 findings" in zero_err
    assert "Published review candidates: 0" in zero_err
    assert "0 candidates" in zero_err
    report = _load_report(tmp_path / "zero.json")
    assert report["candidates"] == []
    assert report["findings"] == []


def test_f12_logging_levels_and_single_published_count(tmp_path: Path) -> None:
    root = _write_root(tmp_path, "ordinary", ORDINARY)
    info_out = tmp_path / "info.json"
    info = _scan_cli(root, info_out)
    assert info.exit_code == 0, info.stderr
    info_err = info.stderr or ""
    assert (info.stdout or "") == ""
    assert info_err.count("Published review candidates:") == 1
    assert "IR candidate discovery:" in info_err
    assert "IR candidates: ir/candidates.jsonl" not in info_err

    debug = CliRunner().invoke(
        app,
        [
            "scan",
            "--root",
            str(root),
            "--rules",
            str(RULES),
            "--env-config",
            str(CI_ENV),
            "--llm",
            "none",
            "--out",
            str(tmp_path / "debug.json"),
            "--log-level",
            "DEBUG",
        ],
    )
    assert debug.exit_code == 0, debug.stderr
    debug_err = debug.stderr or ""
    assert "IR candidates: ir/candidates.jsonl" in debug_err
    assert debug_err.count("Published review candidates:") == 1

    warning = CliRunner().invoke(
        app,
        [
            "scan",
            "--root",
            str(root),
            "--rules",
            str(RULES),
            "--env-config",
            str(CI_ENV),
            "--llm",
            "none",
            "--out",
            str(tmp_path / "warn.json"),
            "--log-level",
            "WARNING",
        ],
    )
    assert warning.exit_code == 0, warning.stderr
    warning_err = warning.stderr or ""
    assert "IR candidate discovery:" not in warning_err
    assert "Published review candidates:" not in warning_err
    assert "Scan analysis complete:" not in warning_err
