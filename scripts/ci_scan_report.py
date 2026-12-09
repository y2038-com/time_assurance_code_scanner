# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Helpers for the deterministic TACS GitHub Actions workflow pilot.

``validate-env`` checks the explicit target environment config before a scan.
``finalize`` checks the structure and internal consistency of the serialized
``findings.json`` as a deterministic (``--llm none``) report, then writes a small
provenance file and a Markdown job summary. The report itself is never
rewritten.

These checks do not establish that the report is authentic, that no records
were dropped before it was serialized, or that the scanned code is free of
time rollover defects. Exit status is non-zero when a check fails, so a report
that fails them is not published as a successful scan result.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

MIN_RISK_CHOICES = ("low", "medium", "high")
REPORT_COLLECTIONS = ("candidates", "assessments", "findings")
# Full SHA-1 or SHA-256 object name, lowercase as printed by git rev-parse.
COMMIT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
EVENT_NAME = re.compile(r"[a-z_]+")
MAX_LISTED_PROBLEMS = 10


class ReportValidationError(Exception):
    """The canonical report is missing, malformed, or not a deterministic scan."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json_object(path: Path, what: str) -> dict[str, Any]:
    if not path.is_file():
        raise ReportValidationError(f"{what} not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReportValidationError(f"{what} is not readable JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ReportValidationError(f"{what} must be a JSON object")
    return payload


def validate_environment_config(config: dict[str, Any]) -> str:
    """Return the config_id, or raise with every schema and target error found."""
    from envui.cli.validate_env import EnvironmentValidator
    from tacs.core.config_validator import ConfigValidator

    is_valid, errors = EnvironmentValidator().validate(config)
    target_ok, config_id, target_error = ConfigValidator.validate_config(config)
    problems = list(errors)
    if not target_ok or not config_id:
        problems.append(target_error or "unrecognized target environment")
    if problems or not is_valid:
        raise ReportValidationError(
            "environment config is invalid: " + "; ".join(problems)
        )
    return config_id


def _summary_problems(name: str, reported: Any, expected: Any) -> list[str]:
    """Compare a raw JSON summary with the one recomputed from the arrays.

    Values are compared as they appear in the JSON, so a count that the public
    model would coerce (``"5"``, ``true``) or default (absent) does not pass.
    """
    if not isinstance(reported, dict):
        return [f"meta.{name} is missing"]
    problems = []
    for key, value in expected.model_dump().items():
        actual = reported.get(key)
        if type(actual) is not int or actual != value:
            problems.append(f"meta.{name}.{key} is {actual!r}, expected {value}")
    return problems


def _finding_problems(findings: list[dict[str, Any]]) -> list[str]:
    """Classification fields that only model analysis sets in function-first output."""
    problems = []
    for index, finding in enumerate(findings):
        where = f"findings[{index}]"
        if finding.get("y2038_issue") != "abstain":
            problems.append(f"{where}.y2038_issue is {finding.get('y2038_issue')!r}")
        confidence = finding.get("confidence")
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or confidence != 0
        ):
            problems.append(f"{where}.confidence is {confidence!r}")
        for key in ("y2106_issue", "issue_type"):
            if finding.get(key) not in (None, "abstain"):
                problems.append(f"{where}.{key} is {finding.get(key)!r}")
        if finding.get("issues"):
            problems.append(f"{where}.issues is not empty")
    return problems


def validate_report(payload: dict[str, Any], env_config: dict[str, Any]) -> None:
    """Raise unless ``payload`` is a consistent deterministic report for ``env_config``."""
    from pydantic import ValidationError

    from tacs.core.candidate_evidence import summarize_serialized_candidates
    from tacs.core.model_assessment import summarize_serialized_assessments
    from tacs.core.schema import PUBLIC_RESULT_SCHEMA_VERSION, ScanResults

    expected_config_id = validate_environment_config(env_config)

    missing = [key for key in REPORT_COLLECTIONS if not isinstance(payload.get(key), list)]
    if missing:
        raise ReportValidationError(
            "report must contain JSON arrays for: " + ", ".join(missing)
        )

    try:
        ScanResults.model_validate(payload)
    except ValidationError as exc:
        raise ReportValidationError(
            f"report does not match the public result schema: {exc}"
        ) from exc

    problems: list[str] = []
    if payload.get("schema_version") != PUBLIC_RESULT_SCHEMA_VERSION:
        problems.append(
            f"schema_version is {payload.get('schema_version')!r}, "
            f"expected {PUBLIC_RESULT_SCHEMA_VERSION!r}"
        )

    meta = payload["meta"]
    if meta.get("llm_provider") != "none" or meta.get("model") != "none":
        problems.append("report was not produced with --llm none")
    if meta.get("reasoning_effort") is not None:
        problems.append(
            f"reasoning_effort is {meta.get('reasoning_effort')!r}, expected null"
        )
    if meta.get("analysis_status") != "not_requested":
        problems.append(
            f"analysis_status is {meta.get('analysis_status')!r}, "
            "expected 'not_requested' for a deterministic scan"
        )

    candidates, assessments, findings = (payload[key] for key in REPORT_COLLECTIONS)
    if assessments:
        problems.append(
            f"assessments[] has {len(assessments)} entries; a deterministic report has none"
        )
    problems.extend(
        _summary_problems(
            "candidate_summary",
            meta.get("candidate_summary"),
            summarize_serialized_candidates(candidates, findings_count=len(findings)),
        )
    )
    problems.extend(
        _summary_problems(
            "assessment_summary",
            meta.get("assessment_summary"),
            summarize_serialized_assessments(assessments, findings_count=len(findings)),
        )
    )
    problems.extend(_finding_problems(findings))

    reported_env = meta.get("environment_config")
    if not isinstance(reported_env, dict):
        problems.append("meta.environment_config is missing")
    else:
        for key, value in env_config.items():
            if reported_env.get(key) != value:
                problems.append(
                    f"meta.environment_config.{key} does not match the target config"
                )
        if reported_env.get("config_id") != expected_config_id:
            problems.append(
                f"meta.environment_config.config_id is "
                f"{reported_env.get('config_id')!r}, expected {expected_config_id!r}"
            )

    if problems:
        shown = problems[:MAX_LISTED_PROBLEMS]
        if len(problems) > len(shown):
            shown.append(f"... and {len(problems) - len(shown)} more")
        raise ReportValidationError("; ".join(shown))


def build_provenance(
    *,
    payload: dict[str, Any],
    report_path: Path,
    rules_path: Path,
    env_config_path: Path,
    source_sha: str,
    min_risk: str,
    tacs_version: str,
    event_name: str | None = None,
    pull_request_head_sha: str | None = None,
) -> dict[str, Any]:
    meta = payload["meta"]
    return {
        "tacs_version": tacs_version,
        "report_schema_version": payload.get("schema_version"),
        "source_revision": source_sha,
        "event_name": event_name,
        "pull_request_head_revision": pull_request_head_sha,
        "analysis_mode": "deterministic",
        "llm_provider": meta.get("llm_provider"),
        "min_risk": min_risk,
        "scan_root": meta.get("root"),
        "rules": {
            "path": meta.get("rules_path"),
            "sha256": sha256_file(rules_path),
        },
        "environment_config": {
            "path": env_config_path.as_posix(),
            "sha256": sha256_file(env_config_path),
            "config_id": (meta.get("environment_config") or {}).get("config_id"),
        },
        "report": {
            "file": report_path.name,
            "sha256": sha256_file(report_path),
        },
    }


def _cell(value: Any) -> str:
    """Render a value for a Markdown table cell without letting it alter the markup."""
    if value is None:
        return "unknown"
    text = str(value).replace("\r", " ").replace("\n", " ")
    for char in ("\\", "|", "`", "*", "_", "<", ">", "[", "]"):
        text = text.replace(char, "\\" + char)
    return text


def _capability(value: Any) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "no"


def render_summary(
    payload: dict[str, Any], provenance: dict[str, Any], artifact_name: str
) -> str:
    meta = payload["meta"]
    env = meta.get("environment_config") or {}
    summary = meta.get("candidate_summary") or {}
    metrics = meta.get("metrics") or {}
    risk_counts = Counter(
        str(c.get("risk") or "unknown") for c in payload.get("candidates") or []
    )
    severity_order = ("high", "medium", "low")
    by_risk = ", ".join(
        f"{level}: {risk_counts[level]}"
        for level in sorted(
            risk_counts,
            key=lambda r: (severity_order.index(r) if r in severity_order else 3, r),
        )
    ) or "none"
    target = (
        f"{env.get('hardware_model')}, {env.get('time_t_size_bits')}-bit "
        f"{env.get('time_t_signed')} time_t ({env.get('config_id')})"
    )
    rows = [
        ("Scan status", "completed; report passed deterministic consistency checks"),
        ("TACS version", provenance["tacs_version"]),
        ("Scanned revision", provenance["source_revision"]),
        ("Workflow event", provenance.get("event_name")),
    ]
    if provenance.get("pull_request_head_revision"):
        rows.append(("Pull request head (not scanned)", provenance["pull_request_head_revision"]))
    rows += [
        ("Scan root", meta.get("root")),
        ("Target environment", target),
        ("time64 functions available", _capability(env.get("time64_functions_available"))),
        ("_TIME_BITS supported", _capability(env.get("d_time_bits_supported"))),
        ("Analysis mode", "deterministic (LLM disabled)"),
        ("Minimum risk threshold", provenance["min_risk"]),
        ("Rule catalog", f"{meta.get('rules_path')} (sha256 {provenance['rules']['sha256']})"),
        ("Files / lines scanned", f"{metrics.get('total_files')} / {metrics.get('total_lines')}"),
        ("Deterministic candidates", summary.get("total")),
        ("Candidates by rule risk", by_risk),
        ("Functions containing candidates", summary.get("functions_with_candidates")),
        ("Retained compatibility findings", summary.get("findings")),
        ("Artifact", artifact_name),
    ]
    lines = [
        "## TACS deterministic scan (informational)",
        "",
        "| Item | Value |",
        "| --- | --- |",
    ]
    lines.extend(f"| {_cell(k)} | {_cell(v)} |" for k, v in rows)
    lines.extend(
        [
            "",
            (
                "Findings are candidates for human review, not confirmed defects. "
                "No LLM classification was performed, so no finding is model-confirmed."
            ),
            "",
            (
                "A clean scan does not establish that the code is free of time "
                "rollover risks."
            ),
            "",
            (
                "The target environment is a synthetic demonstration configuration, "
                "not a characterization of a deployed product. `findings.json` in the "
                "artifact is the authoritative result."
            ),
            "",
        ]
    )
    return "\n".join(lines)


def _cmd_validate_env(args: argparse.Namespace) -> int:
    path = Path(args.env_config)
    try:
        config = load_json_object(path, "environment config")
        config_id = validate_environment_config(config)
    except ReportValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"environment config valid: {config_id}")
    return 0


def _cmd_finalize(args: argparse.Namespace) -> int:
    import tacs

    report_path = Path(args.report)
    env_config_path = Path(args.env_config)
    rules_path = Path(args.rules)
    event_name = args.event_name or None
    pr_head_sha = args.pr_head_sha or None
    try:
        if not COMMIT_ID.fullmatch(args.source_sha):
            raise ReportValidationError(
                f"--source-sha must be a full lowercase hex commit id: {args.source_sha!r}"
            )
        if pr_head_sha is not None and not COMMIT_ID.fullmatch(pr_head_sha):
            raise ReportValidationError(
                f"--pr-head-sha must be a full lowercase hex commit id: {pr_head_sha!r}"
            )
        if event_name is not None and not EVENT_NAME.fullmatch(event_name):
            raise ReportValidationError(f"--event-name is not an event name: {event_name!r}")
        env_config = load_json_object(env_config_path, "environment config")
        payload = load_json_object(report_path, "report")
        validate_report(payload, env_config)
        if not rules_path.is_file():
            raise ReportValidationError(f"rules file not found: {rules_path}")
    except ReportValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    provenance = build_provenance(
        payload=payload,
        report_path=report_path,
        rules_path=rules_path,
        env_config_path=env_config_path,
        source_sha=args.source_sha,
        min_risk=args.min_risk,
        tacs_version=tacs.__version__,
        event_name=event_name,
        pull_request_head_sha=pr_head_sha,
    )
    Path(args.provenance_out).write_text(
        json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
    )
    if args.summary_out:
        with open(args.summary_out, "a", encoding="utf-8") as handle:
            handle.write(render_summary(payload, provenance, args.artifact_name))
    print(f"report valid: {report_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    env_cmd = sub.add_parser("validate-env", help="Validate a target environment config")
    env_cmd.add_argument("env_config")
    env_cmd.set_defaults(func=_cmd_validate_env)

    fin = sub.add_parser("finalize", help="Validate findings.json; write provenance and summary")
    fin.add_argument("--report", required=True)
    fin.add_argument("--env-config", required=True)
    fin.add_argument("--rules", required=True)
    fin.add_argument("--source-sha", required=True, help="Checked-out commit that was scanned")
    fin.add_argument("--event-name", default=None, help="GitHub event that started the run")
    fin.add_argument(
        "--pr-head-sha",
        default=None,
        help="Pull request head commit, recorded separately; it is not what was scanned",
    )
    fin.add_argument("--min-risk", required=True, choices=MIN_RISK_CHOICES)
    fin.add_argument("--artifact-name", required=True)
    fin.add_argument("--provenance-out", required=True)
    fin.add_argument("--summary-out", default=None)
    fin.set_defaults(func=_cmd_finalize)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
