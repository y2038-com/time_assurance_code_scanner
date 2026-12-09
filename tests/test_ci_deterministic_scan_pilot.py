# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Deterministic GitHub Actions scan pilot: target config, report gate, summary.

Mirrors the commands in ``.github/workflows/tacs-scan.yml`` locally. Behavior that
needs a GitHub-hosted runner (artifact upload, ``GITHUB_STEP_SUMMARY`` rendering,
pip install on a clean image) is not exercised here.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tacs.cli import app
from tacs.core.schema import PUBLIC_RESULT_SCHEMA_VERSION

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github" / "workflows" / "tacs-scan.yml"
CI_ENV_CONFIG = REPO / "configs" / "ci.ilp32_signed_32bit.env_config.json"
RULES = REPO / "src" / "tacs" / "rules" / "y2038_sample_rules.json"
PATTERNS = REPO / "tests" / "patterns"
HELPER = REPO / "scripts" / "ci_scan_report.py"

PROVIDER_ENV = {
    "TACS_LLM_PROVIDER": "openai",
    "TACS_PROVIDER": "openai",
    "TACS_MODEL": "gpt-6-luna",
    "OPENAI_API_KEY": "sk-test-not-a-real-key",
    "ANTHROPIC_API_KEY": "test-not-a-real-key",
    "GEMINI_API_KEY": "test-not-a-real-key",
    "OLLAMA_API_KEY": "test-not-a-real-key",
    "OLLAMA_HOST": "https://ollama.com",
}


def _load_helper():
    spec = importlib.util.spec_from_file_location("ci_scan_report", HELPER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


helper = _load_helper()


class ProviderCalled(AssertionError):
    pass


@pytest.fixture
def no_provider_traffic(monkeypatch):
    """Provider-flavored defaults present; any provider request or socket fails."""
    for key, value in PROVIDER_ENV.items():
        monkeypatch.setenv(key, value)
    calls: list[str] = []

    def _refuse(*args, **kwargs):
        calls.append("request")
        raise ProviderCalled("LLM provider request attempted during --llm none scan")

    from tacs.core.llm_client import LLMClient

    monkeypatch.setattr(LLMClient, "_make_api_request", _refuse)
    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)
    return calls


def _scan(root: Path, out: Path, env_config: Path = CI_ENV_CONFIG):
    return CliRunner().invoke(
        app,
        [
            "scan",
            "--root", str(root),
            "--rules", str(RULES),
            "--env-config", str(env_config),
            "--llm", "none",
            "--min-risk", "medium",
            "--out", str(out),
        ],
    )


SCANNED_SHA = "0123456789abcdef0123456789abcdef01234567"


def _finalize(
    report: Path,
    tmp: Path,
    *extra: str,
    env_config: Path = CI_ENV_CONFIG,
    source_sha: str = SCANNED_SHA,
) -> int:
    return helper.main(
        [
            "finalize",
            "--report", str(report),
            "--env-config", str(env_config),
            "--rules", str(RULES),
            "--source-sha", source_sha,
            "--min-risk", "medium",
            "--artifact-name", "tacs-deterministic-results",
            "--provenance-out", str(tmp / "provenance.json"),
            "--summary-out", str(tmp / "summary.md"),
            *extra,
        ]
    )


def _stable(payload: dict[str, Any]) -> dict[str, Any]:
    """Candidate and finding content without run-volatile metadata."""
    return {
        "candidates": payload["candidates"],
        "findings": payload["findings"],
        "candidate_summary": payload["meta"]["candidate_summary"],
        "environment_config": payload["meta"]["environment_config"],
    }


@pytest.fixture(scope="module")
def pattern_scan(tmp_path_factory):
    work = tmp_path_factory.mktemp("ci-pilot")
    out = work / "findings.json"
    mp = pytest.MonkeyPatch()
    try:
        mp.chdir(work)
        result = _scan(PATTERNS, out)
    finally:
        mp.undo()
    assert result.exit_code == 0, result.output
    return work, out, json.loads(out.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def clean_scan(tmp_path_factory):
    work = tmp_path_factory.mktemp("ci-pilot-clean")
    src = work / "src"
    src.mkdir()
    (src / "math_only.c").write_text(
        "int add(int a, int b)\n{\n    return a + b;\n}\n", encoding="utf-8"
    )
    out = work / "findings.json"
    mp = pytest.MonkeyPatch()
    try:
        mp.chdir(work)
        result = _scan(src, out)
    finally:
        mp.undo()
    assert result.exit_code == 0, result.output
    return work, out, json.loads(out.read_text(encoding="utf-8"))


# --- target environment config -------------------------------------------------


def test_ci_env_config_is_explicit_ilp32_signed_32bit_with_unknown_capabilities():
    config = json.loads(CI_ENV_CONFIG.read_text(encoding="utf-8"))
    assert helper.validate_environment_config(config) == "ilp32_signed_32bit"
    assert config["hardware_model"] == "ILP32"
    assert config["time_t_size_bits"] == 32
    assert config["time_t_signed"] == "signed"
    assert config["time64_functions_available"] is None
    assert config["d_time_bits_supported"] is None
    assert config["d_time_bits_setting"] == "unknown"
    assert config["mitigation_path"] == "upgrade_env"
    assert "Synthetic" in config["notes"] and "illustrative" in config["notes"]


def test_validate_env_cli_accepts_ci_config(capsys):
    assert helper.main(["validate-env", str(CI_ENV_CONFIG)]) == 0
    assert "ilp32_signed_32bit" in capsys.readouterr().out


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c.update(hardware_model="ARM"),
        lambda c: c.update(d_time_bits_setting="not_available"),
        lambda c: c.pop("c_library"),
        lambda c: c.update(mitigation_path=None),
    ],
)
def test_validate_env_rejects_invalid_config(tmp_path, mutate, capsys):
    config = json.loads(CI_ENV_CONFIG.read_text(encoding="utf-8"))
    mutate(config)
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(config), encoding="utf-8")
    assert helper.main(["validate-env", str(bad)]) == 1
    assert "invalid" in capsys.readouterr().err


def test_scan_fails_visibly_for_invalid_target_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = json.loads(CI_ENV_CONFIG.read_text(encoding="utf-8"))
    config["hardware_model"] = "ARM"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(config), encoding="utf-8")
    out = tmp_path / "findings.json"
    result = _scan(PATTERNS, out, env_config=bad)
    assert result.exit_code != 0
    assert not out.exists()


# --- pattern fixture scan ------------------------------------------------------


def test_pattern_scan_is_valid_deterministic_report(pattern_scan):
    _, _, payload = pattern_scan
    config = json.loads(CI_ENV_CONFIG.read_text(encoding="utf-8"))
    helper.validate_report(payload, config)
    assert payload["schema_version"] == PUBLIC_RESULT_SCHEMA_VERSION
    meta = payload["meta"]
    assert meta["llm_provider"] == "none"
    assert meta["model"] == "none"
    assert meta["analysis_status"] == "not_requested"
    assert payload["assessments"] == []


def test_pattern_scan_propagates_target_config(pattern_scan):
    _, _, payload = pattern_scan
    config = json.loads(CI_ENV_CONFIG.read_text(encoding="utf-8"))
    reported = payload["meta"]["environment_config"]
    assert {k: reported[k] for k in config} == config
    assert reported["config_id"] == "ilp32_signed_32bit"


def test_pattern_scan_reports_expected_review_candidates(pattern_scan):
    _, _, payload = pattern_scan
    by_id = {c["candidate_id"]: c for c in payload["candidates"]}
    cast = by_id["test_cast_patterns.c:14:0:0:high:cast_from_time"]
    assert cast["discovery_method"] == "time_t_cast"
    assert cast["risk"] == "high"
    methods = {c["discovery_method"] for c in payload["candidates"]}
    assert {"catalog_symbol_match", "time_t_cast", "io_boundary"} <= methods
    assert payload["meta"]["candidate_summary"]["total"] == len(payload["candidates"])
    assert payload["findings"]


def test_finalize_succeeds_despite_high_risk_candidates(pattern_scan, tmp_path):
    _, report, payload = pattern_scan
    assert any(c["risk"] == "high" for c in payload["candidates"])
    assert _finalize(report, tmp_path) == 0

    provenance = json.loads((tmp_path / "provenance.json").read_text(encoding="utf-8"))
    assert provenance["tacs_version"]
    assert provenance["report_schema_version"] == PUBLIC_RESULT_SCHEMA_VERSION
    assert provenance["source_revision"] == SCANNED_SHA
    assert provenance["event_name"] is None
    assert provenance["pull_request_head_revision"] is None
    assert provenance["analysis_mode"] == "deterministic"
    assert provenance["llm_provider"] == "none"
    assert provenance["min_risk"] == "medium"
    assert re.fullmatch(r"[0-9a-f]{64}", provenance["rules"]["sha256"])
    assert provenance["rules"]["path"] == "tacs/rules/y2038_sample_rules.json"
    assert provenance["environment_config"]["config_id"] == "ilp32_signed_32bit"
    assert provenance["report"]["sha256"] == helper.sha256_file(report)


def test_summary_reports_counts_from_the_report(pattern_scan, tmp_path):
    _, report, payload = pattern_scan
    assert _finalize(report, tmp_path) == 0
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    counts = payload["meta"]["candidate_summary"]
    assert f"| Deterministic candidates | {counts['total']} |" in summary
    assert f"| Retained compatibility findings | {counts['findings']} |" in summary
    assert "| Analysis mode | deterministic (LLM disabled) |" in summary
    assert "| time64 functions available | unknown |" in summary
    assert "Findings are candidates for human review, not confirmed defects." in summary
    assert "A clean scan does not establish that the code is free of time" in summary
    assert "| Artifact | tacs-deterministic-results |" in summary
    for finding in payload["findings"][:20]:
        first_line = (finding.get("source_snippet") or "").strip().splitlines()
        if first_line and len(first_line[0]) > 12:
            assert first_line[0] not in summary


def test_repeated_scans_have_identical_candidates_and_findings(pattern_scan, tmp_path, monkeypatch):
    _, _, first = pattern_scan
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "again.json"
    result = _scan(PATTERNS, out)
    assert result.exit_code == 0, result.output
    assert _stable(json.loads(out.read_text(encoding="utf-8"))) == _stable(first)


# --- provider isolation --------------------------------------------------------


def test_scan_makes_no_provider_requests_with_provider_defaults(
    tmp_path, monkeypatch, no_provider_traffic
):
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "findings.json"
    result = _scan(PATTERNS, out)
    assert result.exit_code == 0, result.output
    assert no_provider_traffic == []
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["meta"]["llm_provider"] == "none"
    assert payload["meta"]["model"] == "none"
    text = out.read_text(encoding="utf-8")
    for secret in ("sk-test-not-a-real-key", "test-not-a-real-key"):
        assert secret not in text


def test_provider_guard_detects_requests_when_a_provider_is_selected(
    tmp_path, monkeypatch, no_provider_traffic
):
    monkeypatch.setattr("time.sleep", lambda _s: None)
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    (src / "now.c").write_text(
        "#include <time.h>\nint now32(void)\n{\n    return (int)time(NULL);\n}\n",
        encoding="utf-8",
    )
    CliRunner().invoke(
        app,
        [
            "scan", "--root", str(src), "--rules", str(RULES),
            "--env-config", str(CI_ENV_CONFIG), "--llm", "openai",
            "--out", str(tmp_path / "findings.json"),
        ],
    )
    assert no_provider_traffic, "guard must observe provider requests when one is selected"


def test_ir_scanner_subprocess_imports_no_network_modules():
    source = (REPO / "src" / "tacs" / "python" / "y2038scan_fast_json_group.py").read_text(
        encoding="utf-8"
    )
    assert not re.search(r"^\s*(import|from)\s+(socket|requests|urllib|http)\b", source, re.MULTILINE)


# --- clean fixture -------------------------------------------------------------


def test_clean_fixture_scan_succeeds_with_zero_candidates(clean_scan, tmp_path):
    _, out, payload = clean_scan
    assert payload["candidates"] == []
    assert payload["findings"] == []
    assert payload["assessments"] == []
    assert _finalize(out, tmp_path) == 0
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "| Deterministic candidates | 0 |" in summary
    assert "| Candidates by rule risk | none |" in summary
    assert "A clean scan does not establish" in summary


# --- report gate failures ------------------------------------------------------


def _assert_rejected(report: Path, tmp_path: Path, capsys) -> str:
    assert _finalize(report, tmp_path) == 1
    assert not (tmp_path / "provenance.json").exists()
    assert not (tmp_path / "summary.md").exists()
    return capsys.readouterr().err


def test_finalize_rejects_missing_report(tmp_path, capsys):
    assert "not found" in _assert_rejected(tmp_path / "absent.json", tmp_path, capsys)


def test_finalize_rejects_truncated_report(pattern_scan, tmp_path, capsys):
    _, report, _ = pattern_scan
    bad = tmp_path / "findings.json"
    bad.write_text(report.read_text(encoding="utf-8")[:500], encoding="utf-8")
    assert "not readable JSON" in _assert_rejected(bad, tmp_path, capsys)


def _set_summary(name: str, **values: Any):
    return lambda p: p["meta"][name].update(values)


def _set_finding(**values: Any):
    return lambda p: p["findings"][0].update(values)


ASSESSMENT_ROW = {
    "assessment_id": "a1",
    "function_id": "test_cast_patterns.c@f:1-2",
    "candidate_ids": [],
    "execution_status": "completed",
    "verdict": "yes",
    "confidence": 0.95,
    "reason": "model said yes",
}

REJECTED_REPORTS = [
    ("no meta", lambda p: p.pop("meta"), "public result schema"),
    ("no findings", lambda p: p.pop("findings"), "JSON arrays for: findings"),
    ("no candidates", lambda p: p.pop("candidates"), "JSON arrays for: candidates"),
    ("no assessments", lambda p: p.pop("assessments"), "JSON arrays for: assessments"),
    ("null assessments", lambda p: p.update(assessments=None), "JSON arrays for: assessments"),
    ("schema version", lambda p: p.update(schema_version="9.9"), "schema_version"),
    ("provider", lambda p: p["meta"].update(llm_provider="openai", model="gpt"), "--llm none"),
    ("reasoning effort", lambda p: p["meta"].update(reasoning_effort="low"), "reasoning_effort"),
    ("analysis status", lambda p: p["meta"].update(analysis_status="complete"), "analysis_status"),
    (
        "assessment present",
        lambda p: p["assessments"].append(dict(ASSESSMENT_ROW)),
        "assessments[] has 1 entries",
    ),
    (
        "assessment present, summary agrees",
        lambda p: (
            p["assessments"].append(dict(ASSESSMENT_ROW)),
            p["meta"]["assessment_summary"].update(total=1, completed=1, yes=1),
        ),
        "assessments[] has 1 entries",
    ),
    ("no assessment summary", lambda p: p["meta"].pop("assessment_summary"), "assessment_summary is missing"),
    ("no candidate summary", lambda p: p["meta"].pop("candidate_summary"), "candidate_summary is missing"),
    *[
        (f"assessment {key}", _set_summary("assessment_summary", **{key: 1}), f"assessment_summary.{key}")
        for key in ("total", "completed", "yes", "no", "abstain", "analysis_errors", "not_requested")
    ],
    ("assessment findings", _set_summary("assessment_summary", findings=1), "assessment_summary.findings"),
    ("candidate dropped", lambda p: p["candidates"].pop(), "candidate_summary.total"),
    ("finding dropped", lambda p: p["findings"].pop(), "candidate_summary.findings"),
    *[
        (f"candidate {key}", _set_summary("candidate_summary", **{key: 0}), f"candidate_summary.{key}")
        for key in ("total", "grouped", "ungrouped", "functions_with_candidates", "findings")
    ],
    ("count as string", _set_summary("candidate_summary", total="1142"), "candidate_summary.total"),
    ("count as bool", _set_summary("assessment_summary", completed=False), "assessment_summary.completed"),
    ("finding yes", _set_finding(y2038_issue="yes"), "findings[0].y2038_issue"),
    ("finding no", _set_finding(y2038_issue="no"), "findings[0].y2038_issue"),
    ("finding confidence", _set_finding(confidence=0.5), "findings[0].confidence"),
    ("finding y2106 yes", _set_finding(y2106_issue="yes"), "findings[0].y2106_issue"),
    ("finding y2106 no", _set_finding(y2106_issue="no"), "findings[0].y2106_issue"),
    ("finding issue type", _set_finding(issue_type="y2038"), "findings[0].issue_type"),
    (
        "finding issues",
        _set_finding(issues=[{"type": "y2038", "line": 3, "description": "model"}]),
        "findings[0].issues",
    ),
    ("env field", lambda p: p["meta"]["environment_config"].update(time_t_size_bits=64), "environment_config"),
    ("env missing", lambda p: p["meta"].update(environment_config=None), "environment_config"),
    (
        "env config id",
        lambda p: p["meta"]["environment_config"].update(config_id="lp64_signed_64bit"),
        "config_id is 'lp64_signed_64bit', expected 'ilp32_signed_32bit'",
    ),
]


@pytest.mark.parametrize(
    "mutate, message",
    [pytest.param(m, msg, id=name) for name, m, msg in REJECTED_REPORTS],
)
def test_finalize_rejects_inconsistent_report(pattern_scan, tmp_path, capsys, mutate, message):
    _, _, payload = pattern_scan
    tampered = copy.deepcopy(payload)
    mutate(tampered)
    bad = tmp_path / "findings.json"
    bad.write_text(json.dumps(tampered), encoding="utf-8")
    assert message in _assert_rejected(bad, tmp_path, capsys)


@pytest.mark.parametrize("collection", ["candidates", "assessments", "findings"])
def test_finalize_rejects_zero_candidate_report_missing_a_collection(
    clean_scan, tmp_path, capsys, collection
):
    _, _, payload = clean_scan
    tampered = copy.deepcopy(payload)
    tampered.pop(collection)
    bad = tmp_path / "findings.json"
    bad.write_text(json.dumps(tampered), encoding="utf-8")
    assert f"JSON arrays for: {collection}" in _assert_rejected(bad, tmp_path, capsys)


def test_many_problems_are_listed_with_a_bound(pattern_scan):
    tampered = copy.deepcopy(pattern_scan[2])
    for finding in tampered["findings"]:
        finding["y2038_issue"] = "yes"
    config = json.loads(CI_ENV_CONFIG.read_text(encoding="utf-8"))
    with pytest.raises(helper.ReportValidationError, match=r"\.\.\. and \d+ more"):
        helper.validate_report(tampered, config)


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(_set_finding(y2106_issue="abstain"), id="y2106 abstain"),
        pytest.param(lambda p: p["findings"][0].pop("y2106_issue"), id="y2106 absent"),
        pytest.param(lambda p: p["findings"][0].pop("issue_type"), id="issue_type absent"),
        pytest.param(lambda p: p["findings"][0].pop("issues"), id="issues absent"),
        pytest.param(lambda p: p["meta"].pop("reasoning_effort"), id="reasoning_effort absent"),
    ],
)
def test_deterministic_variants_are_accepted(pattern_scan, mutate):
    tampered = copy.deepcopy(pattern_scan[2])
    mutate(tampered)
    helper.validate_report(tampered, json.loads(CI_ENV_CONFIG.read_text(encoding="utf-8")))


def test_io_boundary_evidence_is_accepted(pattern_scan, tmp_path):
    _, report, payload = pattern_scan
    io_findings = [f for f in payload["findings"] if f.get("io_category")]
    assert io_findings, "fixture must carry deterministic I/O-boundary findings"
    assert all(f.get("remediation_class") for f in io_findings)
    assert any(c["discovery_method"] == "io_boundary" for c in payload["candidates"])
    assert _finalize(report, tmp_path) == 0


@pytest.mark.parametrize(
    "option, value",
    [
        ("--source-sha", "abc123"),
        ("--source-sha", "HEAD"),
        ("--source-sha", ""),
        ("--source-sha", SCANNED_SHA.upper()),
        ("--source-sha", SCANNED_SHA[:-1]),
        ("--source-sha", SCANNED_SHA + "0"),
        ("--source-sha", f"{SCANNED_SHA}\n"),
        ("--pr-head-sha", "refs/pull/1/head"),
        ("--pr-head-sha", "$(id)"),
        ("--event-name", "push; rm -rf /"),
    ],
)
def test_finalize_rejects_invalid_revision_inputs(pattern_scan, tmp_path, capsys, option, value):
    _, report, _ = pattern_scan
    if option == "--source-sha":
        code = _finalize(report, tmp_path, source_sha=value)
    else:
        code = _finalize(report, tmp_path, option, value)
    assert code == 1
    assert not (tmp_path / "provenance.json").exists()
    assert not (tmp_path / "summary.md").exists()
    assert option in capsys.readouterr().err


def test_provenance_separates_scanned_revision_from_pr_head(pattern_scan, tmp_path):
    _, report, _ = pattern_scan
    head = "f" * 40
    assert _finalize(report, tmp_path, "--event-name", "pull_request", "--pr-head-sha", head) == 0
    provenance = json.loads((tmp_path / "provenance.json").read_text(encoding="utf-8"))
    assert provenance["source_revision"] == SCANNED_SHA
    assert provenance["event_name"] == "pull_request"
    assert provenance["pull_request_head_revision"] == head
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert f"| Scanned revision | {SCANNED_SHA} |" in summary
    assert f"| Pull request head (not scanned) | {head} |" in summary


def test_provenance_without_pull_request_head(pattern_scan, tmp_path):
    _, report, _ = pattern_scan
    assert _finalize(report, tmp_path, "--event-name", "push", "--pr-head-sha", "") == 0
    provenance = json.loads((tmp_path / "provenance.json").read_text(encoding="utf-8"))
    assert provenance["event_name"] == "push"
    assert provenance["pull_request_head_revision"] is None
    assert "Pull request head" not in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_finalize_does_not_rewrite_report(pattern_scan, tmp_path):
    _, report, _ = pattern_scan
    before = report.read_bytes()
    assert _finalize(report, tmp_path) == 0
    assert report.read_bytes() == before


def test_summary_cells_cannot_inject_markup():
    assert helper._cell("a|b`c\nd") == "a\\|b\\`c d"


# --- workflow definition -------------------------------------------------------


def test_workflow_is_read_only_pinned_and_deterministic():
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "name: TACS Deterministic Scan" in text
    assert "name: TACS (informational)" in text
    assert "pull_request_target" not in text
    assert re.search(r"^permissions:\n  contents: read\n\n", text, re.MULTILINE)
    assert "write" not in re.sub(r"#.*", "", text).split("jobs:")[0]
    assert "secrets." not in text
    assert "continue-on-error" not in text
    assert "persist-credentials: false" in text
    assert "TACS_LLM_PROVIDER: none" in text
    assert "--llm none" in text
    assert "--log-llm" not in text and "--debug-llm-raw" not in text
    assert "--allow-raw-code-logging" not in text
    assert "retention-days: 14" in text
    assert "if-no-files-found: error" in text
    for line in re.findall(r"uses:\s*(\S+)", text):
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", line), line


def _run_script_lines(text: str) -> list[str]:
    """Lines of shell source in ``run:`` steps (block and single-line forms)."""
    lines = text.splitlines()
    script: list[str] = []
    index = 0
    while index < len(lines):
        match = re.match(r"^(\s*)(?:- )?run:\s*(.*)$", lines[index])
        index += 1
        if not match:
            continue
        indent, rest = len(match.group(1)), match.group(2)
        if rest not in ("|", ">"):
            script.append(rest)
            continue
        while index < len(lines) and (
            not lines[index].strip() or len(lines[index]) - len(lines[index].lstrip()) > indent
        ):
            script.append(lines[index])
            index += 1
    return script


def test_workflow_shell_source_has_no_expressions():
    script = _run_script_lines(WORKFLOW.read_text(encoding="utf-8"))
    assert any("tacs scan" in line for line in script)
    assert not [line for line in script if "${{" in line]


def test_workflow_event_data_reaches_shell_only_through_env():
    text = WORKFLOW.read_text(encoding="utf-8")
    event_lines = [line.strip() for line in text.splitlines() if "github.event" in line]
    assert event_lines == ["TACS_PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}"]


def test_workflow_verifies_checked_out_revision_before_scanning():
    text = WORKFLOW.read_text(encoding="utf-8")
    verify = text.index("name: Verify checked-out revision")
    assert verify < text.index("name: Run deterministic scan")
    block = text[verify : text.index("- name:", verify + 1)]
    assert 'scanned="$(git rev-parse HEAD)"' in block
    assert '[ "$scanned" != "$GITHUB_SHA" ]' in block
    assert "exit 1" in block
    assert "TACS_SCANNED_SHA: ${{ steps.revision.outputs.sha }}" in text
    assert '--source-sha "$TACS_SCANNED_SHA"' in text
    assert '--event-name "$GITHUB_EVENT_NAME"' in text
    assert '--pr-head-sha "$TACS_PR_HEAD_SHA"' in text


def test_workflow_step_order_and_failure_note():
    text = WORKFLOW.read_text(encoding="utf-8")
    order = [
        "name: Run deterministic scan",
        "name: Validate report and write summary",
        "name: Upload results",
        "name: Write job summary",
        "name: Record unsuccessful run",
    ]
    positions = [text.index(step) for step in order]
    assert positions == sorted(positions)
    failure = text[text.index("name: Record unsuccessful run") :]
    assert "if: failure()" in failure
    assert "**TACS workflow unsuccessful.** One or more workflow steps failed." in failure
    assert "must" in failure and "not be inferred from this workflow run." in failure
    assert "No validated report was published" not in text


def test_workflow_references_existing_inputs():
    text = WORKFLOW.read_text(encoding="utf-8")
    for rel in (
        "tests/patterns",
        "src/tacs/rules/y2038_sample_rules.json",
        "configs/ci.ilp32_signed_32bit.env_config.json",
        "scripts/ci_scan_report.py",
    ):
        assert rel in text
        assert (REPO / rel).exists(), rel
