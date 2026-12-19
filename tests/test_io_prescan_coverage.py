# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for complete I/O prescan coverage (issue #43)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from report_renderer.sarif.publish import write_sarif_document
from report_renderer.sarif.validate import validate_encoded_sarif
from tacs.core.io_boundary_analyzer import IOBoundaryAnalyzer, IOFunctionRegistry
from tacs.core.pipeline import ScanningPipeline
from tacs.core.schema import PUBLIC_RESULT_SCHEMA_VERSION

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "src" / "tacs" / "rules" / "y2038_sample_rules.json"
SCANNER = REPO / "src" / "tacs" / "python" / "y2038scan_fast_json_group.py"
ENV_CONFIG = REPO / "configs" / "ci.ilp32_signed_32bit.env_config.json"

FORMER_BOUNDARY = 8192
HEADER = "#include <stdio.h>\n#include <time.h>\n#include <unistd.h>\n"
QUALIFYING_CALL = 'printf("%lld", stamp);'
QUALIFYING_BODY = (
    "void show_stamp(void) {\n"
    "    time_t stamp = time(NULL);\n"
    f"    {QUALIFYING_CALL}\n"
    "}\n"
)


def _pad_to(prefix: str, offset: int) -> str:
    if len(prefix) > offset:
        raise AssertionError(f"prefix length {len(prefix)} exceeds offset {offset}")
    return prefix + (" " * (offset - len(prefix)))


def _io_pattern() -> re.Pattern[str]:
    names = "|".join(re.escape(name) for name in IOFunctionRegistry.ALL_FUNCTIONS)
    return re.compile(r"\b(" + names + r")\s*\(", re.IGNORECASE)


def _first_io_offset(text: str) -> int | None:
    match = _io_pattern().search(text)
    return None if match is None else match.start()


def _source_line_at(text: str, offset: int) -> int:
    return text[:offset].count("\n") + 1


def _source_with_call_at(call: str, offset: int, *, suffix: str = "") -> str:
    """Build a translation unit whose requested call text starts at offset."""
    lead = HEADER + "void show_stamp(void) {\n    time_t stamp = time(NULL);\n    "
    text = _pad_to(lead, offset) + call
    if suffix:
        text += suffix
    if not text.endswith("\n"):
        text += "\n"
    text += "}\n"
    if text.find(call) != offset:
        raise AssertionError(f"call text does not start at offset {offset}")
    return text


def _write(path: Path, text: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    return path


def _pipeline(**kwargs) -> ScanningPipeline:
    options = {
        "scanner_path": str(SCANNER),
        "llm_type": "none",
        "model": "none",
        "environment_config_path": str(ENV_CONFIG),
    }
    options.update(kwargs)
    return ScanningPipeline(**options)


def _scan(root: Path, tmp_path: Path, *, include: list[str] | None = None, exclude: list[str] | None = None, **pipeline_kwargs):
    pipeline = _pipeline(**pipeline_kwargs)
    results = pipeline.scan(
        root_path=str(root),
        rules_path=str(RULES),
        include_patterns=include or ["**/*.c", "**/*.h", "**/*.cpp"],
        exclude_patterns=exclude if exclude is not None else [],
        min_risk="medium",
        session_dir=str(tmp_path / "session"),
    )
    out = tmp_path / "findings.json"
    pipeline.save_results(results, str(out))
    payload = json.loads(out.read_text(encoding="utf-8"))
    return payload, out


def _io_candidates(payload: dict) -> list[dict]:
    return [c for c in payload["candidates"] if c["discovery_method"] == "io_boundary"]


def _analyzer(**kwargs) -> IOBoundaryAnalyzer:
    env = json.loads(ENV_CONFIG.read_text(encoding="utf-8"))
    options = {
        "time_t_aliases": {},
        "time_bearing_symbols": {"time_t"},
        "environment_config": env,
        "enable_io_analysis": True,
        "score_threshold": 6.0,
    }
    options.update(kwargs)
    return IOBoundaryAnalyzer(**options)


@pytest.mark.parametrize(
    ("label", "offset"),
    [
        ("near_beginning", 200),
        ("immediately_before", FORMER_BOUNDARY - len('printf("%lld", stamp);') - 8),
        ("match_ends_at_boundary", FORMER_BOUNDARY - len("printf(")),
        ("across_boundary", FORMER_BOUNDARY - 3),
        ("starts_at_boundary", FORMER_BOUNDARY),
        ("immediately_after", FORMER_BOUNDARY + 1),
        ("well_beyond", 20000),
        ("near_end", 40000),
    ],
)
def test_qualifying_formatted_io_is_published_regardless_of_offset(
    tmp_path: Path, label: str, offset: int
) -> None:
    root = tmp_path / label
    source = _source_with_call_at(QUALIFYING_CALL, offset)
    _write(root / "late.c", source)
    decoded = (root / "late.c").read_text(encoding="utf-8")
    assert decoded.find(QUALIFYING_CALL) == offset
    assert _first_io_offset(decoded) == offset
    expected_line = _source_line_at(decoded, offset)

    payload, _out = _scan(root, tmp_path)
    io_hits = _io_candidates(payload)
    assert len(io_hits) == 1
    hit = io_hits[0]
    assert hit["symbol"] == "printf"
    assert hit["risk"] == "medium"
    assert hit["file"] == "late.c"
    assert hit["line"] == expected_line
    assert hit["candidate_id"] == f"late.c:{expected_line}:0:0:medium:printf"
    assert payload["schema_version"] == PUBLIC_RESULT_SCHEMA_VERSION


def test_cpp_and_nested_late_calls_are_published(tmp_path: Path) -> None:
    root = tmp_path / "tree"
    nested = _source_with_call_at(QUALIFYING_CALL, 12000)
    cpp = _source_with_call_at(QUALIFYING_CALL, 13000)
    assert _first_io_offset(nested) == 12000
    assert _first_io_offset(cpp) == 13000
    _write(root / "src" / "nested.c", nested)
    _write(root / "late.cpp", cpp)
    payload, _out = _scan(root, tmp_path)
    files = sorted(c["file"] for c in _io_candidates(payload))
    assert files == ["late.cpp", "src/nested.c"]


def test_long_line_utf8_invalid_bytes_whitespace_and_case(tmp_path: Path) -> None:
    root = tmp_path / "formats"

    long_line = _pad_to(HEADER + "int pad = 0; ", 9000) + 'void show_stamp(void){ time_t stamp = time(NULL); printf("%lld", stamp); }\n'
    _write(root / "long_line.c", long_line)

    utf8 = HEADER + ("é" * 9000) + "\n" + QUALIFYING_BODY
    _write(root / "utf8.c", utf8)

    invalid = HEADER.encode("utf-8") + (b"\xff\xfe" * 100) + ((" " * 9000) + "\n" + QUALIFYING_BODY).encode("utf-8")
    _write(root / "invalid.c", invalid)

    spaced_call = "printf" + (" " * 40) + '("%lld", stamp);'
    spaced = _source_with_call_at(spaced_call, FORMER_BOUNDARY - 10)
    _write(root / "spaced.c", spaced)
    assert _first_io_offset(spaced) == FORMER_BOUNDARY - 10
    assert spaced.find("(", spaced.find(spaced_call)) > FORMER_BOUNDARY

    upper = _source_with_call_at('PRINTF("%lld", stamp);', 11000)
    _write(root / "upper.c", upper)
    assert "PRINTF" in upper
    assert _first_io_offset(upper) == 11000

    payload, _out = _scan(root, tmp_path)
    published = {c["file"]: c["symbol"] for c in _io_candidates(payload)}
    assert published == {
        "long_line.c": "printf",
        "utf8.c": "printf",
        "invalid.c": "printf",
        "spaced.c": "printf",
        "upper.c": "printf",
    }


def test_longer_identifier_is_not_treated_as_an_io_call(tmp_path: Path) -> None:
    root = tmp_path / "identifier"
    text = _source_with_call_at('myprintf("%lld", stamp);', 12000)
    _write(root / "glued.c", text)
    assert _first_io_offset(text) is None
    analyzer = _analyzer()
    assert analyzer._identify_files_with_io(str(root), ["**/*.c"], []) == []
    payload, _out = _scan(root, tmp_path)
    assert _io_candidates(payload) == []


def test_negative_controls_and_duplicate_prevention(tmp_path: Path) -> None:
    root = tmp_path / "controls"
    _write(root / "no_io.c", HEADER + (" " * 12000) + "void idle(void) { int value = 1; (void)value; }\n")
    _write(
        root / "text_only.c",
        _pad_to(HEADER, 12000) + 'void text_only(void) { char buf[8]; printf("%s", buf); }\n',
    )
    early = HEADER + QUALIFYING_BODY
    late = (
        "void show_later(void) {\n"
        "    time_t later = time(NULL);\n"
        '    printf("%lld", later);\n'
        "}\n"
    )
    _write(root / "both.c", early + (" " * 12000) + late)

    payload, _out = _scan(root, tmp_path)
    io_hits = _io_candidates(payload)
    assert [c["file"] for c in io_hits] == ["both.c", "both.c"]
    ids = [c["candidate_id"] for c in payload["candidates"]]
    assert len(ids) == len(set(ids))
    both_ids = {c["candidate_id"] for c in io_hits}
    assert both_ids == {
        "both.c:6:0:0:medium:printf",
        "both.c:10:0:0:medium:printf",
    }
    assert all(c["risk"] == "medium" for c in io_hits)


def test_conditional_branches_after_former_boundary_are_both_analyzed(tmp_path: Path) -> None:
    root = tmp_path / "conds"
    body = (
        "void show_stamp(void) {\n"
        "    time_t stamp = time(NULL);\n"
        "#if defined(FIRST_BRANCH)\n"
        '    printf("%lld", stamp);\n'
        "#else\n"
        '    printf("%lld", stamp);\n'
        "#endif\n"
        "}\n"
    )
    text = _pad_to(HEADER, 12000) + body
    _write(root / "conds.c", text)
    assert text.find("printf") >= FORMER_BOUNDARY
    payload, _out = _scan(root, tmp_path)
    io_hits = _io_candidates(payload)
    assert len(io_hits) == 2
    assert {c["symbol"] for c in io_hits} == {"printf"}
    assert len({c["line"] for c in io_hits}) == 2
    assert len({c["candidate_id"] for c in io_hits}) == 2


def test_late_raw_io_is_selected_without_changing_publication_threshold(tmp_path: Path) -> None:
    early_root = tmp_path / "raw_early"
    late_root = tmp_path / "raw_late"
    raw_body = (
        "void store_stamp(void) {\n"
        "    time_t stamp = time(NULL);\n"
        "    int fd = 1;\n"
        "    write(fd, &stamp, sizeof(time_t));\n"
        "}\n"
    )
    _write(early_root / "raw.c", HEADER + raw_body)
    late_text = _pad_to(HEADER, 12000) + raw_body
    _write(late_root / "raw.c", late_text)
    assert late_text.find("write") >= FORMER_BOUNDARY

    early_analyzer = _analyzer()
    late_analyzer = _analyzer()
    early_selected = early_analyzer._identify_files_with_io(str(early_root), ["**/*.c"], [])
    late_selected = late_analyzer._identify_files_with_io(str(late_root), ["**/*.c"], [])
    assert [Path(p).name for p in early_selected] == ["raw.c"]
    assert [Path(p).name for p in late_selected] == ["raw.c"]

    early_analyzer.update_time_context({}, {"time_t"}, {early_selected[0]: {"stamp"}})
    late_analyzer.update_time_context({}, {"time_t"}, {late_selected[0]: {"stamp"}})
    early_analyzer.score_threshold = 0.0
    late_analyzer.score_threshold = 0.0
    early_detail = early_analyzer._analyze_file(early_selected[0])
    late_detail = late_analyzer._analyze_file(late_selected[0])
    assert [(c.symbol, c.io_score) for c in early_detail] == [("write", 3.0)]
    assert [(c.symbol, c.io_score) for c in late_detail] == [("write", 3.0)]

    early_payload, _ = _scan(early_root, tmp_path / "early_scan")
    late_payload, _ = _scan(late_root, tmp_path / "late_scan")
    assert _io_candidates(early_payload) == []
    assert _io_candidates(late_payload) == []


def test_prescan_preserves_eligibility_and_does_not_open_rejected_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "repo"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    _write(root / "keep.c", HEADER + QUALIFYING_BODY)
    _write(root / "nested" / "inner.c", HEADER + QUALIFYING_BODY)
    _write(root / "skip_me" / "hidden.c", HEADER + QUALIFYING_BODY)
    _write(root / "notes.txt", 'printf("%lld", 1);\n')
    exact = _write(root / "exact.c", HEADER + QUALIFYING_BODY)
    limit = exact.stat().st_size
    _write(root / "over.c", (HEADER + QUALIFYING_BODY + "/* oversized canary */\n"))
    (root / "broken.c").symlink_to(root / "missing.c")
    (root / "alias.c").symlink_to(root / "keep.c")
    canary = outside / "secret.c"
    _write(canary, "/* CANARY_OUTSIDE_ROOT */\n" + HEADER + QUALIFYING_BODY)
    (root / "escape.c").symlink_to(canary)

    opened: list[str] = []
    real_open = open

    def tracking_open(file, *args, **kwargs):
        opened.append(str(file))
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr("builtins.open", tracking_open)
    analyzer = _analyzer(max_file_size=limit)
    selected = analyzer._identify_files_with_io(
        str(root), ["**/*.c", "**/*.h"], ["**/skip_me/**"]
    )
    selected_names = sorted(Path(p).name for p in selected)
    assert selected_names == ["exact.c", "inner.c", "keep.c"]
    opened_names = {Path(p).name for p in opened}
    assert "over.c" not in opened_names
    assert "hidden.c" not in opened_names
    assert "notes.txt" not in opened_names
    assert "secret.c" not in opened_names
    assert "escape.c" not in opened_names
    assert canary.read_text(encoding="utf-8").startswith("/* CANARY_OUTSIDE_ROOT */")

    payload, _out = _scan(
        root,
        tmp_path / "scan",
        include=["**/*.c", "**/*.h"],
        exclude=["**/skip_me/**"],
        max_file_size=limit,
    )
    metrics = payload["meta"]["metrics"]
    assert metrics["files_skipped_too_large"] == 1
    assert metrics["skipped_too_large"][0]["path"] == "over.c"
    assert metrics["files_skipped_external"] == 1
    assert metrics["skipped_external"] == ["escape.c"]
    published = sorted(c["file"] for c in _io_candidates(payload))
    assert published == ["exact.c", "keep.c", "nested/inner.c"]


class _ReadFailingFile:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        return False

    def read(self, *args, **kwargs):
        raise OSError("simulated read failure")


def _assert_no_canary(capsys: pytest.CaptureFixture[str]) -> None:
    captured = capsys.readouterr()
    assert "CANARY_SOURCE_SHOULD_NOT_APPEAR" not in captured.out
    assert "CANARY_SOURCE_SHOULD_NOT_APPEAR" not in captured.err


def test_mocked_prescan_open_failure_is_controlled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "mocked-open"
    _write(
        root / "locked.c",
        "/* CANARY_SOURCE_SHOULD_NOT_APPEAR */\n" + HEADER + QUALIFYING_BODY,
    )
    real_open = open

    def failing_open(file, *args, **kwargs):
        if Path(str(file)).name == "locked.c":
            raise OSError("simulated open failure")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr("builtins.open", failing_open)
    analyzer = _analyzer()
    assert analyzer._identify_files_with_io(str(root), ["**/*.c"], []) == []
    _assert_no_canary(capsys)
    payload, _out = _scan(root, tmp_path / "scan")
    _assert_no_canary(capsys)
    assert _io_candidates(payload) == []


def test_mocked_prescan_read_failure_is_controlled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "mocked-read"
    _write(
        root / "locked.c",
        "/* CANARY_SOURCE_SHOULD_NOT_APPEAR */\n" + HEADER + QUALIFYING_BODY,
    )
    real_open = open

    def failing_open(file, *args, **kwargs):
        if Path(str(file)).name == "locked.c":
            return _ReadFailingFile()
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr("builtins.open", failing_open)
    analyzer = _analyzer()
    assert analyzer._identify_files_with_io(str(root), ["**/*.c"], []) == []
    _assert_no_canary(capsys)


def test_unreadable_file_fails_closed_without_source_disclosure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "unreadable"
    source = _write(
        root / "locked.c",
        "/* CANARY_SOURCE_SHOULD_NOT_APPEAR */\n" + HEADER + QUALIFYING_BODY,
    )
    os.chmod(source, 0)
    try:
        try:
            source.read_bytes()
        except OSError:
            unreadable = True
        else:
            unreadable = False
        if not unreadable:
            pytest.skip("chmod 000 did not make the fixture unreadable")
        analyzer = _analyzer()
        assert analyzer._identify_files_with_io(str(root), ["**/*.c"], []) == []
        payload, _out = _scan(root, tmp_path / "scan")
        _assert_no_canary(capsys)
        assert _io_candidates(payload) == []
    finally:
        os.chmod(source, 0o644)


def test_late_candidate_reporting_sarif_and_deterministic_repeat(tmp_path: Path) -> None:
    root = tmp_path / "report"
    _write(root / "late.c", _source_with_call_at(QUALIFYING_CALL, 15000))
    first, first_path = _scan(root, tmp_path / "first")
    second, _second_path = _scan(root, tmp_path / "second")

    def stable(payload: dict) -> dict:
        meta = dict(payload["meta"])
        meta.pop("timestamp", None)
        return {
            "schema_version": payload["schema_version"],
            "candidates": payload["candidates"],
            "findings": payload["findings"],
            "meta": meta,
        }

    assert first["schema_version"] == "1.3"
    assert stable(first) == stable(second)
    io_hits = _io_candidates(first)
    assert len(io_hits) == 1
    hit = io_hits[0]
    assert hit["file"] == "late.c"
    assert hit["discovery_method"] == "io_boundary"
    assert hit["risk"] == "medium"
    assert hit["candidate_id"].startswith("late.c:")
    assert first["meta"]["candidate_summary"]["total"] == len(first["candidates"])
    assert len({c["candidate_id"] for c in first["candidates"]}) == len(first["candidates"])
    assert first["meta"]["assessment_summary"]["total"] == 0
    assert first["findings"]

    before = first_path.read_bytes()
    sarif_path = tmp_path / "late.sarif"
    from tacs.core.schema import ScanResults

    results = ScanResults.model_validate(first)
    write_sarif_document(results, sarif_path, input_path=first_path)
    assert first_path.read_bytes() == before
    encoded = sarif_path.read_text(encoding="utf-8")
    expected_ids = {c["candidate_id"] for c in first["candidates"]}
    validate_encoded_sarif(
        encoded,
        expected_result_count=len(expected_ids),
        expected_candidate_ids=expected_ids,
    )
    sarif = json.loads(encoded)
    locations = [
        result
        for result in sarif["runs"][0]["results"]
        if (result.get("properties") or {}).get("tacsCandidateId") == hit["candidate_id"]
    ]
    assert len(locations) == 1
    physical = locations[0]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"].endswith("late.c")
    assert physical["region"]["startLine"] == hit["line"]
    assert locations[0]["level"] == "note"
    assert "Findings are candidates for human review, not confirmed defects." in locations[0]["message"]["text"]
    assert "%lld" not in encoded
    assert "one_line_snippet" not in encoded
    assert "source_snippet" not in encoded
