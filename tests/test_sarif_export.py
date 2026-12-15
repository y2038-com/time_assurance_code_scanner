# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""SARIF 2.1.0 export tests (issue #30 MVP + corrective D1–D13)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from report_renderer.sarif.convert import COLUMN_KIND, convert_scan_results_to_sarif
from report_renderer.sarif.errors import SarifExportError
from report_renderer.sarif.fingerprint import (
    FINGERPRINT_PROPERTY,
    FINGERPRINT_VERSION,
    build_tacs_partial_fingerprint,
)
from report_renderer.sarif.load import load_scan_results_for_sarif
from report_renderer.sarif.publish import write_sarif_document
from report_renderer.sarif.rules import resolve_rule_id, synthetic_rule_id
from report_renderer.sarif.uri import (
    apply_path_prefix,
    encode_artifact_uri,
    map_candidate_uri,
    validate_path_prefix,
)
from report_renderer.sarif.validate import (
    validate_against_sarif_schema,
    validate_encoded_sarif,
)
from tacs.batch_render_reports import main as render_main
from tacs.cli import app
from tacs.core.schema import CandidateEvidence

REF_DIR = Path("/tmp/tacs-sarif-mvp/refs")
PHASE1A = REF_DIR / "phase1a_findings.json"
PHASE1B = REF_DIR / "phase1b_findings.json"
ZERO = REF_DIR / "zero_findings.json"
LLM_REPORT = Path(
    "results/embeddedos_pilot_v01/luna_low/20261125T095341Z_0bbf8b/"
    "repos/github__embeddedos-org__eos__1132ad865232/findings.json"
)


def _minimal_candidate(**overrides):
    base = {
        "candidate_id": "a.c:1:0:0:high:time_t",
        "file": "a.c",
        "line": 1,
        "col_start": None,
        "col_end": None,
        "symbol": "time_t",
        "symbol_role": None,
        "risk": "high",
        "description": "desc",
        "one_line_snippet": "time_t t;",
        "discovery_method": "catalog_symbol_match",
        "rule_id": "TACS-RULE-0192",
        "function_id": "a.c@main:1-3",
        "analysis_coverage": "grouped",
        "propagation_paths": None,
    }
    base.update(overrides)
    return base


def _minimal_report(*, candidates=None, assessments=None, findings=None, **meta_over):
    cands = candidates if candidates is not None else [_minimal_candidate()]
    assesses = assessments if assessments is not None else []
    finds = findings if findings is not None else []
    grouped = sum(1 for c in cands if c.get("analysis_coverage") == "grouped")
    ungrouped = len(cands) - grouped
    functions = {
        c.get("function_id")
        for c in cands
        if c.get("analysis_coverage") == "grouped" and c.get("function_id")
    }
    completed = yes = no = abstain = errors = not_req = 0
    for a in assesses:
        st = a["execution_status"]
        if st == "completed":
            completed += 1
            if a.get("verdict") == "yes":
                yes += 1
            elif a.get("verdict") == "no":
                no += 1
            elif a.get("verdict") == "abstain":
                abstain += 1
        elif st == "analysis_error":
            errors += 1
        elif st == "not_requested":
            not_req += 1
    meta = {
        "root": "src",
        "rules_path": "tacs/rules/y2038_sample_rules.json",
        "model": "none",
        "llm_provider": "none",
        "reasoning_effort": None,
        "confidence_floor": 0.0,
        "metrics": {
            "total_files": 1,
            "total_lines": 3,
            "total_chars": 10,
            "total_words": 2,
            "max_line_length": 10,
            "avg_line_length": 3.0,
            "max_file_length": 3,
            "avg_file_length": 3.0,
        },
        "timestamp": "2026-01-01T00:00:00Z",
        "environment_config": {
            "config_id": "ilp32_signed_32bit",
            "hardware_model": "ILP32",
            "time_t_size_bits": 32,
            "time_t_signed": "signed",
        },
        "candidate_summary": {
            "total": len(cands),
            "grouped": grouped,
            "ungrouped": ungrouped,
            "functions_with_candidates": len(functions),
            "findings": len(finds),
        },
        "analysis_status": "not_requested",
        "assessment_summary": {
            "total": len(assesses),
            "completed": completed,
            "yes": yes,
            "no": no,
            "abstain": abstain,
            "analysis_errors": errors,
            "not_requested": not_req,
            "findings": len(finds),
        },
    }
    meta.update(meta_over)
    return {
        "schema_version": "1.3",
        "meta": meta,
        "candidates": cands,
        "assessments": assesses,
        "findings": finds,
    }


def _write_report(tmp_path: Path, report: dict) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "findings.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path


def _export(tmp_path: Path, report: dict, *, prefix=None) -> dict:
    src = _write_report(tmp_path, report)
    out = tmp_path / "out.sarif"
    results = load_scan_results_for_sarif(src)
    write_sarif_document(results, out, path_prefix=prefix, input_path=src)
    return json.loads(out.read_text(encoding="utf-8"))


def _assessment(
    *,
    assessment_id: str,
    status: str,
    verdict=None,
    confidence=None,
    candidate_ids=None,
    analysis_mode="function_first",
    function_id="a.c@main:1-3",
):
    return {
        "assessment_id": assessment_id,
        "function_id": function_id,
        "candidate_ids": candidate_ids
        if candidate_ids is not None
        else ["a.c:1:0:0:high:time_t"],
        "execution_status": status,
        "verdict": verdict,
        "confidence": confidence,
        "reason": "bounded",
        "analysis_mode": analysis_mode,
    }


# --- URI / path mapping ---


@pytest.mark.parametrize(
    "path",
    [
        "/abs.c",
        "C:\\windows\\x.c",
        "\\\\server\\share\\x.c",
        "file:x.c",
        "a/../b.c",
        "a/%2e%2e/b.c",
        "",
        " ",
        "a\x00b.c",
    ],
)
def test_rejects_unsafe_paths(path: str) -> None:
    with pytest.raises(SarifExportError):
        if path in {"", " "}:
            apply_path_prefix(path, None)
        else:
            encode_artifact_uri(path)


def test_path_prefix_and_encoding_round_trip() -> None:
    assert apply_path_prefix("session.c", "src") == "src/session.c"
    assert apply_path_prefix(r"dir\file.c", None) == "dir/file.c"
    uri = encode_artifact_uri("dir/my file%.c")
    assert " " not in uri
    assert "%20" in uri or "%25" in uri
    # Space filename vs literal %20 remain distinct identities.
    space_uri = encode_artifact_uri("dir/my file.c")
    encoded_uri = encode_artifact_uri("dir/my%20file.c")
    assert space_uri != encoded_uri
    assert map_candidate_uri("session.c", "src") == "src/session.c"


def test_path_prefix_validation_distinctions() -> None:
    validate_path_prefix(None)
    with pytest.raises(SarifExportError, match="path_prefix_empty"):
        validate_path_prefix("")
    with pytest.raises(SarifExportError):
        validate_path_prefix("/abs")
    with pytest.raises(SarifExportError):
        validate_path_prefix("a/../b")
    validate_path_prefix("src")


def test_non_ascii_path_encoding() -> None:
    uri = encode_artifact_uri("src/café.c")
    assert " " not in uri


# --- Rules and fingerprints ---


def test_synthetic_and_catalog_rule_ids() -> None:
    catalog = CandidateEvidence.model_validate(_minimal_candidate())
    assert resolve_rule_id(catalog) == "TACS-RULE-0192"
    disc = CandidateEvidence.model_validate(
        _minimal_candidate(
            rule_id=None,
            discovery_method="time_t_cast",
            symbol="cast_from_time",
            candidate_id="a.c:2:0:0:high:cast_from_time",
        )
    )
    assert resolve_rule_id(disc) == synthetic_rule_id("time_t_cast")
    assert resolve_rule_id(disc).startswith("TACS-DISC-")


def test_fingerprint_json_array_unambiguous() -> None:
    """D2: structured JSON array prevents pipe-delimiter preimage collisions."""
    a = build_tacs_partial_fingerprint(
        artifact_uri="src/a|b.c",
        rule_id="TACS-RULE-0192",
        discovery_method="catalog_symbol_match",
        symbol="time_t",
        line=10,
        candidate_id="id",
    )
    b = build_tacs_partial_fingerprint(
        artifact_uri="src/a",
        rule_id="b.c|TACS-RULE-0192",
        discovery_method="catalog_symbol_match",
        symbol="time_t",
        line=10,
        candidate_id="id",
    )
    assert a != b
    # Identical inputs → identical fingerprints.
    assert (
        build_tacs_partial_fingerprint(
            artifact_uri="src/a|b.c",
            rule_id="TACS-RULE-0192",
            discovery_method="catalog_symbol_match",
            symbol="time_t",
            line=10,
            candidate_id="id",
        )
        == a
    )
    # Unicode consistency.
    u1 = build_tacs_partial_fingerprint(
        artifact_uri="src/café.c",
        rule_id="R",
        discovery_method="catalog_symbol_match",
        symbol="シンボル",
        line=1,
        candidate_id="c1",
    )
    payload = json.dumps(
        [FINGERPRINT_VERSION, "src/café.c", "R", "catalog_symbol_match", "シンボル", 1, "c1"],
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    assert u1 == hashlib.sha256(payload.encode("utf-8")).hexdigest()
    assert FINGERPRINT_PROPERTY == "tacs/v1"


def test_fingerprint_distinguishes_similar_candidates() -> None:
    a = build_tacs_partial_fingerprint(
        artifact_uri="src/a.c",
        rule_id="TACS-RULE-0192",
        discovery_method="catalog_symbol_match",
        symbol="time_t",
        line=10,
        candidate_id="a.c:10:0:0:high:time_t",
    )
    b = build_tacs_partial_fingerprint(
        artifact_uri="src/a.c",
        rule_id="TACS-RULE-0192",
        discovery_method="catalog_symbol_match",
        symbol="time_t",
        line=11,
        candidate_id="a.c:11:0:0:high:time_t",
    )
    assert a != b
    assert len(a) == 64


# --- Mapping and assessments ---


def test_one_result_per_candidate_and_zero(tmp_path: Path) -> None:
    cands = [
        _minimal_candidate(),
        _minimal_candidate(
            candidate_id="a.c:2:0:0:medium:time",
            line=2,
            symbol="time",
            risk="medium",
            rule_id="TACS-RULE-0040",
            function_id="a.c@main:1-3",
        ),
        _minimal_candidate(
            candidate_id="a.c:3:0:0:high:cast_from_time",
            line=3,
            symbol="cast_from_time",
            rule_id=None,
            discovery_method="time_t_cast",
            function_id=None,
            analysis_coverage="ungrouped",
        ),
    ]
    doc = _export(tmp_path, _minimal_report(candidates=cands), prefix="src")
    assert len(doc["runs"][0]["results"]) == 3
    assert doc["runs"][0]["columnKind"] == COLUMN_KIND
    assert all(r["level"] == "note" for r in doc["runs"][0]["results"])
    assert all("kind" not in r for r in doc["runs"][0]["results"])
    validate_against_sarif_schema(doc)

    empty = _export(tmp_path / "z", _minimal_report(candidates=[]))
    assert empty["runs"][0]["results"] == []
    assert empty["runs"][0]["columnKind"] == COLUMN_KIND
    validate_against_sarif_schema(empty)


@pytest.mark.parametrize(
    "assessment,availability,verdict",
    [
        (None, "not_requested", None),
        (
            _assessment(
                assessment_id="assessment:a.c@main:1-3",
                status="completed",
                verdict="yes",
                confidence=0.8,
            ),
            "associated",
            "yes",
        ),
        (
            _assessment(
                assessment_id="assessment:a.c@main:1-3",
                status="completed",
                verdict="no",
                confidence=0.7,
            ),
            "associated",
            "no",
        ),
        (
            _assessment(
                assessment_id="assessment:a.c@main:1-3",
                status="completed",
                verdict="abstain",
                confidence=0.0,
            ),
            "associated",
            "abstain",
        ),
        (
            _assessment(
                assessment_id="assessment:a.c@main:1-3",
                status="analysis_error",
                verdict=None,
                confidence=None,
            ),
            "analysis_error",
            None,
        ),
    ],
)
def test_assessment_semantics(
    tmp_path: Path, assessment, availability, verdict
) -> None:
    assessments = []
    meta_over = {}
    if assessment is not None:
        assessments = [assessment]
        meta_over["analysis_status"] = (
            "failed" if assessment["execution_status"] == "analysis_error" else "complete"
        )
    report = _minimal_report(assessments=assessments, **meta_over)
    doc = _export(tmp_path, report)
    props = doc["runs"][0]["results"][0]["properties"]
    assert props["tacsAssessmentAvailability"] == availability
    assert "tacsAssessmentId" not in props
    assert "tacsAdditionalAssessmentIds" not in props
    linked = props["tacsAssessments"]
    if assessment is None:
        assert linked == []
    else:
        assert len(linked) == 1
        assert linked[0]["assessmentId"] == assessment["assessment_id"]
        if verdict is None:
            assert "verdict" not in linked[0]
        else:
            assert linked[0]["verdict"] == verdict
    msg = doc["runs"][0]["results"][0]["message"]["text"]
    assert "review candidate" in msg.lower()


def test_missing_assessment_when_analysis_complete(tmp_path: Path) -> None:
    other = _assessment(
        assessment_id="assessment:other",
        status="completed",
        verdict="no",
        confidence=0.5,
        candidate_ids=[],
        function_id="b.c@f:1-2",
    )
    report = _minimal_report(assessments=[other], analysis_status="complete")
    doc = _export(tmp_path, report)
    assert (
        doc["runs"][0]["results"][0]["properties"]["tacsAssessmentAvailability"]
        == "missing"
    )


def test_d7_error_then_completed_preserves_both(tmp_path: Path) -> None:
    """D7: first linked assessment analysis_error, second completed — both kept."""
    assessments = [
        _assessment(
            assessment_id="assessment:err",
            status="analysis_error",
            verdict=None,
            confidence=None,
        ),
        _assessment(
            assessment_id="assessment:ok",
            status="completed",
            verdict="yes",
            confidence=0.9,
        ),
    ]
    report = _minimal_report(assessments=assessments, analysis_status="partial")
    doc = _export(tmp_path, report)
    props = doc["runs"][0]["results"][0]["properties"]
    ids = [a["assessmentId"] for a in props["tacsAssessments"]]
    assert ids == ["assessment:err", "assessment:ok"]
    assert props["tacsAssessmentAvailability"] == "mixed"
    assert "analysis error" in doc["runs"][0]["results"][0]["message"]["text"]
    assert "yes" in doc["runs"][0]["results"][0]["message"]["text"]


def test_multiple_assessments_conflicting_and_modes(tmp_path: Path) -> None:
    assessments = [
        _assessment(
            assessment_id="assessment:a",
            status="completed",
            verdict="yes",
            confidence=0.9,
            analysis_mode="function_first",
        ),
        _assessment(
            assessment_id="assessment:b",
            status="completed",
            verdict="no",
            confidence=0.2,
            analysis_mode="legacy_pass1",
        ),
        _assessment(
            assessment_id="assessment:c",
            status="analysis_error",
            verdict=None,
            confidence=None,
        ),
        _assessment(
            assessment_id="assessment:d",
            status="not_requested",
            verdict=None,
            confidence=None,
        ),
    ]
    report = _minimal_report(assessments=assessments, analysis_status="partial")
    doc = _export(tmp_path, report)
    props = doc["runs"][0]["results"][0]["properties"]
    assert len(props["tacsAssessments"]) == 4
    assert [a["assessmentId"] for a in props["tacsAssessments"]] == [
        "assessment:a",
        "assessment:b",
        "assessment:c",
        "assessment:d",
    ]
    assert props["tacsAssessments"][0]["confidence"] == 0.9
    assert props["tacsAssessments"][1]["confidence"] == 0.2
    assert props["tacsAssessments"][0]["analysisMode"] == "function_first"
    assert props["tacsAssessments"][1]["analysisMode"] == "legacy_pass1"
    assert props["tacsAssessmentAvailability"] == "mixed"
    msg = doc["runs"][0]["results"][0]["message"]["text"]
    assert "Associated model assessments:" in msg
    assert "1 yes" in msg and "1 no" in msg


# --- D1 raw validation ---


@pytest.mark.parametrize(
    "field,value",
    [
        ("line", "1"),
        ("line", True),
        ("line", 1.0),
        ("col_start", "0"),
        ("col_start", True),
        ("col_start", 0.0),
        ("col_end", False),
    ],
)
def test_rejects_coerced_integer_fields(tmp_path: Path, field, value) -> None:
    cand = _minimal_candidate(**{field: value})
    if field.startswith("col"):
        cand["col_start"] = 0 if field == "col_end" else value
        cand["col_end"] = 4 if field == "col_start" else value
        if field == "col_start":
            cand["col_start"] = value
        else:
            cand["col_end"] = value
    report = _minimal_report(candidates=[cand])
    path = _write_report(tmp_path, report)
    with pytest.raises(SarifExportError):
        load_scan_results_for_sarif(path)


def test_rejects_string_and_bool_confidence(tmp_path: Path) -> None:
    for bad in ("0.8", True, False):
        report = _minimal_report(
            assessments=[
                _assessment(
                    assessment_id="a1",
                    status="completed",
                    verdict="yes",
                    confidence=bad,
                )
            ],
            analysis_status="complete",
        )
        path = _write_report(tmp_path / str(type(bad).__name__), report)
        with pytest.raises(SarifExportError):
            load_scan_results_for_sarif(path)


def test_rejects_missing_required_nested_and_bad_summary_types(tmp_path: Path) -> None:
    report = _minimal_report()
    del report["candidates"][0]["symbol"]
    with pytest.raises(SarifExportError, match="candidate_missing_field"):
        load_scan_results_for_sarif(_write_report(tmp_path / "m", report))

    report = _minimal_report()
    report["meta"]["candidate_summary"]["total"] = "1"
    with pytest.raises(SarifExportError, match="candidate_summary"):
        load_scan_results_for_sarif(_write_report(tmp_path / "s", report))


def test_rejects_invalid_risk_and_duplicate_refs(tmp_path: Path) -> None:
    report = _minimal_report(candidates=[_minimal_candidate(risk="critical")])
    with pytest.raises(SarifExportError, match="candidate_risk_domain"):
        load_scan_results_for_sarif(_write_report(tmp_path / "r", report))

    report = _minimal_report(
        assessments=[
            _assessment(
                assessment_id="a1",
                status="completed",
                verdict="yes",
                confidence=0.5,
                candidate_ids=["a.c:1:0:0:high:time_t", "a.c:1:0:0:high:time_t"],
            )
        ],
        analysis_status="complete",
    )
    with pytest.raises(SarifExportError, match="duplicate_candidate_ref"):
        load_scan_results_for_sarif(_write_report(tmp_path / "d", report))


def test_rejects_malformed_and_duplicate_keys(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(SarifExportError, match="malformed_json"):
        load_scan_results_for_sarif(bad)

    dup = tmp_path / "dup.json"
    dup.write_text('{"a":1,"a":2}', encoding="utf-8")
    with pytest.raises(SarifExportError, match="duplicate_json_key"):
        load_scan_results_for_sarif(dup)


def test_rejects_unsupported_schema_and_summary_mismatch(tmp_path: Path) -> None:
    report = _minimal_report()
    report["schema_version"] = "1.2"
    path = _write_report(tmp_path, report)
    with pytest.raises(SarifExportError, match="unsupported_schema_version"):
        load_scan_results_for_sarif(path)

    report = _minimal_report()
    report["meta"]["candidate_summary"]["total"] = 99
    path = _write_report(tmp_path / "m", report)
    with pytest.raises(SarifExportError, match="candidate_summary_total"):
        load_scan_results_for_sarif(path)


def test_rejects_duplicate_candidate_ids_and_bad_refs(tmp_path: Path) -> None:
    report = _minimal_report(
        candidates=[
            _minimal_candidate(),
            _minimal_candidate(line=2, candidate_id="a.c:1:0:0:high:time_t"),
        ]
    )
    path = _write_report(tmp_path, report)
    with pytest.raises(SarifExportError, match="duplicate_candidate_id"):
        load_scan_results_for_sarif(path)

    report = _minimal_report(
        assessments=[
            _assessment(
                assessment_id="assessment:x",
                status="completed",
                verdict="no",
                confidence=0.1,
                candidate_ids=["missing"],
            )
        ],
        analysis_status="complete",
    )
    path = _write_report(tmp_path / "r", report)
    with pytest.raises(SarifExportError, match="unknown_candidate_ref"):
        load_scan_results_for_sarif(path)


def test_rejects_nonfinite_numbers(tmp_path: Path) -> None:
    report = _minimal_report()
    text = json.dumps(report)
    text = text.replace("0.0", "NaN", 1)
    path = tmp_path / "nan.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(SarifExportError):
        load_scan_results_for_sarif(path)


def test_unknown_finding_function_id_does_not_fail(tmp_path: Path) -> None:
    finding = {
        "file": "a.c",
        "region": {"start_line": 1, "end_line": 3},
        "lines": [1, 2, 3],
        "symbol": "",
        "severity": "medium",
        "confidence": 0.0,
        "reason": "LLM analysis disabled",
        "y2038_issue": "abstain",
        "source_snippet": "int main(){}",
        "function_id": "unknown",
    }
    report = _minimal_report(findings=[finding])
    doc = _export(tmp_path, report)
    assert len(doc["runs"][0]["results"]) == 1


# --- Columns / Unicode ---


def test_unicode_code_point_columns(tmp_path: Path) -> None:
    """D4: supplementary-plane character is one code point, two UTF-16 units."""
    # U+1F600 precedes the match; Python offset of 't' in "😀time" is 1.
    snippet = "😀time_t t;"
    match_start = snippet.index("time_t")
    match_end = match_start + len("time_t")
    assert match_start == 1  # one Unicode code point before match
    assert len("😀".encode("utf-16-le")) // 2 == 2  # two UTF-16 code units
    cand = _minimal_candidate(
        col_start=match_start,
        col_end=match_end,
        one_line_snippet=snippet,
        symbol="time_t",
    )
    doc = _export(tmp_path, _minimal_report(candidates=[cand]))
    region = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert doc["runs"][0]["columnKind"] == "unicodeCodePoints"
    assert region["startColumn"] == match_start + 1
    assert region["endColumn"] == match_end + 1


def test_partial_columns_omitted(tmp_path: Path) -> None:
    cand = _minimal_candidate(col_start=0, col_end=None)
    doc = _export(tmp_path, _minimal_report(candidates=[cand]))
    region = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert "startColumn" not in region
    assert "endColumn" not in region


# --- Privacy / publication ---


def test_omits_snippets_and_rejects_overwrite_input(tmp_path: Path) -> None:
    report = _minimal_report()
    src = _write_report(tmp_path, report)
    out = tmp_path / "out.sarif"
    results = load_scan_results_for_sarif(src)
    write_sarif_document(results, out, input_path=src)
    text = out.read_text(encoding="utf-8")
    assert "one_line_snippet" not in text
    assert "time_t t;" not in text
    assert "source_snippet" not in text
    with pytest.raises(SarifExportError, match="refusing_overwrite"):
        write_sarif_document(results, src, input_path=src)


def test_rejects_hardlink_alias(tmp_path: Path) -> None:
    src = _write_report(tmp_path, _minimal_report())
    alias = tmp_path / "alias.json"
    os.link(src, alias)
    results = load_scan_results_for_sarif(src)
    with pytest.raises(SarifExportError, match="refusing_overwrite"):
        write_sarif_document(results, alias, input_path=src)
    assert src.read_bytes() == alias.read_bytes()


def test_preserves_existing_output_on_failure(tmp_path: Path) -> None:
    good = _write_report(tmp_path, _minimal_report())
    out = tmp_path / "out.sarif"
    write_sarif_document(load_scan_results_for_sarif(good), out, input_path=good)
    original = out.read_bytes()
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(SarifExportError):
        write_sarif_document(load_scan_results_for_sarif(bad), out, input_path=bad)
    assert out.read_bytes() == original


def test_rejects_symlink_destination(tmp_path: Path) -> None:
    report = _minimal_report()
    src = _write_report(tmp_path, report)
    target = tmp_path / "real.sarif"
    target.write_text("old", encoding="utf-8")
    link = tmp_path / "link.sarif"
    link.symlink_to(target)
    with pytest.raises(SarifExportError, match="destination_is_symlink"):
        write_sarif_document(
            load_scan_results_for_sarif(src), link, input_path=src
        )
    assert target.read_text(encoding="utf-8") == "old"


def test_secret_canary_in_symbol_rejected(tmp_path: Path) -> None:
    report = _minimal_report(
        candidates=[_minimal_candidate(symbol="token api_key=secret")]
    )
    with pytest.raises(SarifExportError):
        _export(tmp_path, report)


def test_legitimate_symbol_resembling_prohibited_name(tmp_path: Path) -> None:
    """D9: symbol named like a prohibited field must still export."""
    cand = _minimal_candidate(
        symbol="provider_response",
        candidate_id="a.c:1:0:0:high:provider_response",
    )
    doc = _export(tmp_path, _minimal_report(candidates=[cand]))
    assert doc["runs"][0]["results"][0]["properties"]["tacsSymbol"] == "provider_response"


def test_rejects_nested_target_config(tmp_path: Path) -> None:
    report = _minimal_report()
    report["meta"]["environment_config"] = {
        "config_id": {"nested": True},
        "hardware_model": "ILP32",
        "time_t_size_bits": 32,
        "time_t_signed": True,
    }
    with pytest.raises(SarifExportError, match="target_config"):
        _export(tmp_path, report)


def test_rejects_identity_truncation(tmp_path: Path) -> None:
    long_id = "x" * 600
    report = _minimal_report(
        candidates=[_minimal_candidate(candidate_id=long_id)]
    )
    with pytest.raises(SarifExportError, match="candidate_id"):
        _export(tmp_path, report)


def test_zero_candidate_rejects_empty_and_unsafe_prefix(tmp_path: Path) -> None:
    report = _minimal_report(candidates=[])
    src = _write_report(tmp_path, report)
    results = load_scan_results_for_sarif(src)
    with pytest.raises(SarifExportError, match="path_prefix_empty"):
        write_sarif_document(results, tmp_path / "a.sarif", path_prefix="", input_path=src)
    with pytest.raises(SarifExportError):
        write_sarif_document(
            results, tmp_path / "b.sarif", path_prefix="../x", input_path=src
        )
    write_sarif_document(
        results, tmp_path / "c.sarif", path_prefix="src", input_path=src
    )


# --- CLI ---


def test_cli_sarif_and_incompatible_options(tmp_path: Path) -> None:
    src = _write_report(tmp_path, _minimal_report())
    out = tmp_path / "x.sarif"
    assert (
        render_main(
            [str(src), "--format", "sarif", "--out", str(out), "--log-level", "WARNING"]
        )
        == 0
    )
    assert out.is_file()
    with pytest.raises(SystemExit, match="--only"):
        render_main([str(src), "--format", "sarif", "--only", "yes"])
    with pytest.raises(SystemExit, match="--sarif-path-prefix"):
        render_main([str(src), "--format", "text", "--sarif-path-prefix", "src"])
    with pytest.raises(SystemExit, match="--group-by"):
        render_main([str(src), "--format", "sarif", "--group-by", "file"])


def test_cli_default_out_and_public_invocation(tmp_path: Path) -> None:
    src = _write_report(tmp_path, _minimal_report())
    assert render_main([str(src), "--format", "sarif", "--log-level", "WARNING"]) == 0
    assert (tmp_path / "findings.sarif").is_file()
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "render",
            str(src),
            "--format",
            "sarif",
            "--out",
            str(tmp_path / "cli.sarif"),
            "--log-level",
            "WARNING",
        ],
    )
    assert result.exit_code == 0, result.output
    assert (tmp_path / "cli.sarif").is_file()


def test_cli_rejects_symlink_destination(tmp_path: Path) -> None:
    """D13: public CLI must reject symlink outs (not resolve them away)."""
    src = _write_report(tmp_path, _minimal_report())
    real = tmp_path / "real.sarif"
    real.write_text("preserve-me", encoding="utf-8")
    link = tmp_path / "link.sarif"
    link.symlink_to(real)
    with pytest.raises(SystemExit, match="destination_is_symlink|sarif export failed"):
        render_main(
            [
                str(src),
                "--format",
                "sarif",
                "--out",
                str(link),
                "--log-level",
                "WARNING",
            ]
        )
    assert real.read_text(encoding="utf-8") == "preserve-me"
    assert link.is_symlink()

    dangling = tmp_path / "dangling.sarif"
    dangling.symlink_to(tmp_path / "missing-target.sarif")
    with pytest.raises(SystemExit):
        render_main(
            [
                str(src),
                "--format",
                "sarif",
                "--out",
                str(dangling),
                "--log-level",
                "WARNING",
            ]
        )
    assert dangling.is_symlink()


def test_cli_rejects_symlink_and_hardlink_input_alias(tmp_path: Path) -> None:
    src = _write_report(tmp_path, _minimal_report())
    original = src.read_bytes()
    link_out = tmp_path / "via_link.json"
    link_out.symlink_to(src)
    with pytest.raises(SystemExit):
        render_main(
            [
                str(src),
                "--format",
                "sarif",
                "--out",
                str(link_out),
                "--log-level",
                "WARNING",
            ]
        )
    assert src.read_bytes() == original

    hard = tmp_path / "hard.json"
    os.link(src, hard)
    with pytest.raises(SystemExit):
        render_main(
            [
                str(src),
                "--format",
                "sarif",
                "--out",
                str(hard),
                "--log-level",
                "WARNING",
            ]
        )
    assert src.read_bytes() == original


def test_text_html_baseline_compatibility(tmp_path: Path) -> None:
    """F04/D10: baseline accepts text --group-by/--title; empty HTML title preserved."""
    legacy = {
        "findings": [
            {
                "file": "a.c",
                "region": {"start_line": 10, "end_line": 10},
                "lines": [10],
                "symbol": "time",
                "y2038_issue": "yes",
                "severity": "high",
                "confidence": 0.9,
                "reason": "test finding",
                "source_snippet": "time_t t = time(NULL);",
                "rule": "TIME_T_TRUNCATION",
            }
        ]
    }
    src = tmp_path / "legacy.json"
    src.write_text(json.dumps(legacy), encoding="utf-8")

    assert (
        render_main(
            [str(src), "--format", "text", "--sort", "confidence", "--log-level", "WARNING"]
        )
        == 0
    )
    # Baseline e89c199 accepted these with text (ignored by text renderer).
    assert (
        render_main(
            [str(src), "--format", "text", "--group-by", "file", "--log-level", "WARNING"]
        )
        == 0
    )
    assert (
        render_main(
            [str(src), "--format", "text", "--title", "X", "--log-level", "WARNING"]
        )
        == 0
    )
    # SARIF still rejects them.
    with pytest.raises(SystemExit, match="--group-by"):
        render_main([str(src), "--format", "sarif", "--group-by", "file"])
    with pytest.raises(SystemExit, match="--title"):
        render_main([str(src), "--format", "sarif", "--title", "X"])

    html_out = tmp_path / "custom.html"
    assert (
        render_main(
            [
                str(src),
                "--format",
                "html",
                "--out",
                str(html_out),
                "--title",
                "",
                "--group-by",
                "none",
                "--log-level",
                "WARNING",
            ]
        )
        == 0
    )
    html = html_out.read_text(encoding="utf-8")
    assert "Y2038 Scan Report" not in html
    assert "<title></title>" in html

    assert render_main([str(src), "--format", "html", "--log-level", "WARNING"]) == 0
    assert (tmp_path / "legacy_report.html").is_file()


def test_no_llm_import_side_effects_during_sarif(tmp_path: Path, monkeypatch) -> None:
    def boom(*_a, **_k):
        raise AssertionError("LLM client must not be constructed")

    monkeypatch.setattr("tacs.core.llm_client.LLMClient", boom, raising=False)
    src = _write_report(tmp_path, _minimal_report())
    results = load_scan_results_for_sarif(src)
    convert_scan_results_to_sarif(results)


def test_oasis_notices_packaged() -> None:
    from importlib import resources

    package = resources.files("report_renderer.sarif.schema")
    notices = package.joinpath("OASIS-Notices.txt")
    schema = package.joinpath("sarif-schema-2.1.0.json")
    assert notices.is_file()
    text = notices.read_text(encoding="utf-8")
    assert "Copyright © OASIS Open 2023" in text
    assert "All Rights Reserved" in text
    assert "OASIS IPR Policy" in text
    digest = hashlib.sha256(schema.read_bytes()).hexdigest()
    assert digest == (
        "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
    )


# --- Reference evidence (skip if missing) ---


@pytest.mark.skipif(not PHASE1A.is_file(), reason="Phase 1A reference unavailable")
def test_phase1a_reference(tmp_path: Path) -> None:
    before = PHASE1A.read_bytes()
    results = load_scan_results_for_sarif(PHASE1A)
    assert len(results.candidates) == 1142
    out = tmp_path / "phase1a.sarif"
    write_sarif_document(
        results, out, path_prefix="tests/patterns", input_path=PHASE1A
    )
    assert PHASE1A.read_bytes() == before
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert len(doc["runs"][0]["results"]) == 1142
    assert doc["runs"][0]["columnKind"] == COLUMN_KIND
    expected_ids = {c.candidate_id for c in results.candidates}
    validate_encoded_sarif(
        out.read_text(encoding="utf-8"),
        expected_result_count=1142,
        expected_candidate_ids=expected_ids,
    )
    text2 = write_sarif_document(
        results, tmp_path / "phase1a_b.sarif", path_prefix="tests/patterns", input_path=PHASE1A
    ).read_bytes()
    assert out.read_bytes() == text2


@pytest.mark.skipif(not PHASE1B.is_file(), reason="Phase 1B reference unavailable")
def test_phase1b_reference(tmp_path: Path) -> None:
    results = load_scan_results_for_sarif(PHASE1B)
    assert len(results.candidates) == 14
    out = tmp_path / "phase1b.sarif"
    write_sarif_document(results, out, path_prefix="src", input_path=PHASE1B)
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert len(doc["runs"][0]["results"]) == 14
    special = [
        r
        for r in doc["runs"][0]["results"]
        if r["properties"]["tacsDiscoveryMethod"] in ("time_t_cast", "arithmetic_scanner")
    ]
    assert {r["properties"]["tacsSymbol"] for r in special} == {
        "cast_from_time",
        "arithmetic_+",
    }
    by_symbol = {r["properties"]["tacsSymbol"]: r for r in special}
    assert (
        by_symbol["cast_from_time"]["locations"][0]["physicalLocation"]["region"][
            "startLine"
        ]
        == 21
    )
    assert (
        by_symbol["arithmetic_+"]["locations"][0]["physicalLocation"]["region"][
            "startLine"
        ]
        == 14
    )
    assert all(
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith(
            "src/"
        )
        for r in doc["runs"][0]["results"]
    )


@pytest.mark.skipif(not ZERO.is_file(), reason="Zero-candidate reference unavailable")
def test_zero_candidate_reference(tmp_path: Path) -> None:
    results = load_scan_results_for_sarif(ZERO)
    assert len(results.candidates) == 0
    out = tmp_path / "zero.sarif"
    write_sarif_document(results, out, path_prefix="src", input_path=ZERO)
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["runs"][0]["results"] == []
    validate_against_sarif_schema(doc)
    with pytest.raises(SarifExportError, match="path_prefix_empty"):
        write_sarif_document(results, tmp_path / "bad.sarif", path_prefix="", input_path=ZERO)


@pytest.mark.skipif(not LLM_REPORT.is_file(), reason="LLM reference unavailable")
def test_llm_assisted_reference(tmp_path: Path) -> None:
    results = load_scan_results_for_sarif(LLM_REPORT)
    assert len(results.candidates) == 97
    out = tmp_path / "llm.sarif"
    write_sarif_document(results, out, input_path=LLM_REPORT)
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert len(doc["runs"][0]["results"]) == 97
    expected_ids = {c.candidate_id for c in results.candidates}
    validate_encoded_sarif(
        out.read_text(encoding="utf-8"),
        expected_result_count=97,
        expected_candidate_ids=expected_ids,
    )
    for r in doc["runs"][0]["results"]:
        assert "tacsAssessments" in r["properties"]
        assert isinstance(r["properties"]["tacsAssessments"], list)


# --- Final targeted corrections F01–F04 ---


def test_f01_publication_enforces_candidate_identity_coverage(tmp_path: Path) -> None:
    """F01: substituted candidate ID rejected even when result count matches."""
    from report_renderer.sarif import publish as publish_mod
    from report_renderer.sarif.validate import validate_encoded_sarif as real_validate

    report = _minimal_report(
        candidates=[
            _minimal_candidate(),
            _minimal_candidate(
                candidate_id="a.c:2:0:0:high:time",
                line=2,
                symbol="time",
                rule_id="TACS-RULE-0040",
            ),
        ]
    )
    src = _write_report(tmp_path, report)
    results = load_scan_results_for_sarif(src)
    expected = {c.candidate_id for c in results.candidates}

    # Negative control: count-only validation would accept a substituted ID.
    document = convert_scan_results_to_sarif(results)
    document["runs"][0]["results"][0]["properties"]["tacsCandidateId"] = "substituted-id"
    text = json.dumps(document, indent=2, allow_nan=False, ensure_ascii=False)
    real_validate(text, expected_result_count=2)  # count alone passes
    with pytest.raises(SarifExportError, match="candidate_identity_coverage"):
        real_validate(
            text,
            expected_result_count=2,
            expected_candidate_ids=expected,
        )

    # Production path supplies expected IDs and rejects the mutation.
    def mutating_encode(doc):
        doc["runs"][0]["results"][0]["properties"]["tacsCandidateId"] = "substituted-id"
        return json.dumps(doc, indent=2, allow_nan=False, ensure_ascii=False)

    monkey = pytest.MonkeyPatch()
    try:
        monkey.setattr(publish_mod, "encode_sarif_document", mutating_encode)
        with pytest.raises(SarifExportError, match="candidate_identity_coverage"):
            publish_mod.render_sarif_text(results)
    finally:
        monkey.undo()

    # Happy path still publishes with exact coverage; zero-candidate preserved.
    out = tmp_path / "ok.sarif"
    write_sarif_document(results, out, input_path=src)
    exported = json.loads(out.read_text(encoding="utf-8"))
    got = {r["properties"]["tacsCandidateId"] for r in exported["runs"][0]["results"]}
    assert got == expected

    empty = _export(tmp_path / "z", _minimal_report(candidates=[]))
    assert empty["runs"][0]["results"] == []


def test_f02_structural_validator_rejects_mutated_documents(tmp_path: Path) -> None:
    doc = _export(tmp_path, _minimal_report())
    text = json.dumps(doc)
    expected = {doc["runs"][0]["results"][0]["properties"]["tacsCandidateId"]}

    # Unsafe absolute URI
    bad = json.loads(text)
    bad["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"] = "/etc/passwd"
    with pytest.raises(SarifExportError, match="artifact_uri"):
        validate_encoded_sarif(
            json.dumps(bad), expected_result_count=1, expected_candidate_ids=expected
        )

    # Traversal after decode
    bad = json.loads(text)
    bad["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"] = "%2e%2e/x.c"
    with pytest.raises(SarifExportError, match="artifact_uri"):
        validate_encoded_sarif(
            json.dumps(bad), expected_result_count=1, expected_candidate_ids=expected
        )

    # Unexpected fingerprint property
    bad = json.loads(text)
    bad["runs"][0]["results"][0]["partialFingerprints"]["primaryLocationLineHash"] = "x"
    with pytest.raises(SarifExportError, match="fingerprint_unexpected"):
        validate_encoded_sarif(
            json.dumps(bad), expected_result_count=1, expected_candidate_ids=expected
        )

    # Duplicate assessment IDs
    bad = json.loads(text)
    bad["runs"][0]["results"][0]["properties"]["tacsAssessments"] = [
        {
            "assessmentId": "a1",
            "executionStatus": "completed",
            "verdict": "yes",
            "confidence": 0.5,
            "analysisMode": "function_first",
            "functionId": "f",
        },
        {
            "assessmentId": "a1",
            "executionStatus": "completed",
            "verdict": "no",
            "confidence": 0.1,
            "analysisMode": "function_first",
            "functionId": "f",
        },
    ]
    bad["runs"][0]["results"][0]["properties"]["tacsAssessmentAvailability"] = "associated"
    with pytest.raises(SarifExportError, match="duplicate_assessment_id"):
        validate_encoded_sarif(
            json.dumps(bad), expected_result_count=1, expected_candidate_ids=expected
        )

    # Missing qualification in run properties
    bad = json.loads(text)
    bad["runs"][0]["properties"]["tacsQualifications"] = ["only-one"]
    with pytest.raises(SarifExportError, match="qualifications"):
        validate_encoded_sarif(
            json.dumps(bad), expected_result_count=1, expected_candidate_ids=expected
        )

    # Prohibited structure key (not a symbol string)
    bad = json.loads(text)
    bad["runs"][0]["results"][0]["properties"]["source_snippet"] = "x"
    with pytest.raises(SarifExportError, match="result_unexpected_properties|prohibited"):
        validate_encoded_sarif(
            json.dumps(bad), expected_result_count=1, expected_candidate_ids=expected
        )


def test_f03_message_bound_preserves_assessment_and_qualification() -> None:
    from report_renderer.sarif.safety import (
        LIMIT_MESSAGE,
        QUALIFICATION_REVIEW,
        bound_result_message,
    )

    long_desc = "X" * (LIMIT_MESSAGE + 200)
    assessment = "Associated model assessments: 1 yes, 1 no, 1 analysis error."
    msg = bound_result_message(
        descriptive=long_desc,
        assessment_text=assessment,
        qualification=QUALIFICATION_REVIEW,
    )
    assert len(msg) <= LIMIT_MESSAGE
    assert assessment.rstrip(".") in msg or assessment in msg
    assert QUALIFICATION_REVIEW in msg


def test_f03_target_config_limits_and_signedness(tmp_path: Path) -> None:
    report = _minimal_report()
    report["meta"]["environment_config"]["config_id"] = "c" * 200
    with pytest.raises(SarifExportError, match="target_config"):
        _export(tmp_path / "cfg", report)

    report = _minimal_report()
    report["meta"]["environment_config"]["time_t_signed"] = "maybe"
    with pytest.raises(SarifExportError, match="target_config"):
        _export(tmp_path / "sig", report)

    report = _minimal_report()
    report["meta"]["environment_config"]["time_t_size_bits"] = "32"
    with pytest.raises(SarifExportError, match="target_config"):
        _export(tmp_path / "bits", report)

    # Legitimate string signedness still exports.
    doc = _export(tmp_path / "ok", _minimal_report())
    assert doc["runs"][0]["properties"]["tacsTimeTSigned"] == "signed"
