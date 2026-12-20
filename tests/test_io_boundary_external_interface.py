# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Regression tests for registered ioctl external-interface analysis."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from report_renderer.core import load_scan_document
from report_renderer.renderers import render_html, render_text
from report_renderer.sarif.load import load_scan_results_for_sarif
from report_renderer.sarif.publish import write_sarif_document
from report_renderer.sarif.validate import validate_encoded_sarif
from tacs.core.candidate_utils import (
    CandidateProvenanceConflictError,
    dedupe_candidates,
)
from tacs.core.env_profiles import config_id_to_env_json
from tacs.core.external_interface import (
    CONDITIONAL_QUALIFIER,
    REVIEW_REASON,
    analyze_external_interface_source,
    validate_external_interface_policy,
)
from tacs.core.io_boundary_analyzer import IOBoundaryAnalyzer
from tacs.core.llm_client import LLMClient
from tacs.core.pipeline import ScanningPipeline
from tacs.core.schema import Candidate, PUBLIC_RESULT_SCHEMA_VERSION

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "src" / "tacs" / "rules" / "y2038_sample_rules.json"
SCANNER = REPO / "src" / "tacs" / "python" / "y2038scan_fast_json_group.py"
ENV_CONFIG = REPO / "configs" / "ci.ilp32_signed_32bit.env_config.json"
FORMER_BOUNDARY = 8192

IOCTL_PROTO = "int ioctl(int fd, unsigned long request, ...);\n"


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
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


def _scan(root: Path, tmp_path: Path, **pipeline_kwargs):
    pipeline = _pipeline(**pipeline_kwargs)
    results = pipeline.scan(
        root_path=str(root),
        rules_path=str(RULES),
        include_patterns=["**/*.c", "**/*.h", "**/*.cpp"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(tmp_path / "session"),
    )
    out = tmp_path / "findings.json"
    pipeline.save_results(results, str(out))
    payload = json.loads(out.read_text(encoding="utf-8"))
    return payload, out, pipeline


def _io(payload: dict) -> list[dict]:
    return [c for c in payload["candidates"] if c["discovery_method"] == "io_boundary"]


def _external(payload: dict) -> list[dict]:
    return [
        c
        for c in _io(payload)
        if c.get("symbol_role") == "io_boundary_external_interface_risk"
    ]


def _source(body: str, *, header: str = "#include <time.h>\n") -> str:
    return header + IOCTL_PROTO + body


def test_direct_time_t_declaration_without_assignment(tmp_path: Path) -> None:
    root = tmp_path / "decl"
    _write(
        root / "ioctl_decl.c",
        _source(
            "void set_device_time(int fd) {\n"
            "    time_t timestamp;\n"
            "    ioctl(fd, SET_DEVICE_TIME, &timestamp);\n"
            "}\n"
        ),
    )
    payload, _out, pipeline = _scan(root, tmp_path)
    hits = _external(payload)
    assert len(hits) == 1
    hit = hits[0]
    assert hit["symbol"] == "ioctl"
    assert hit["risk"] == "medium"
    assert hit["line"] == 5
    assert hit["col_start"] == 4
    assert hit["col_end"] == 9
    assert hit["candidate_id"] == "ioctl_decl.c:5:4:9:medium:ioctl"
    assert hit["function_id"] == "ioctl_decl.c@set_device_time:3-6"
    assert REVIEW_REASON in hit["description"]
    assert "timestamp" in hit["description"]
    assert "defective" not in hit["description"].lower()
    assert payload["schema_version"] == PUBLIC_RESULT_SCHEMA_VERSION
    finding = payload["findings"][0]
    assert finding["io_category"] == "external_interface_risk"
    assert finding["remediation_class"] == "manual_interface_review_required"
    precise = [
        key
        for key in pipeline.io_metadata_map
        if key.endswith(":5:4:9:ioctl")
    ]
    assert precise
    meta = pipeline.io_metadata_map[precise[0]]
    assert meta["io_score"] == 7.0
    assert meta["abi_assumptions"]["time_t_size_bits"] == 32
    assert meta["abi_assumptions"]["time_t_signed"] == "signed"


def test_assignment_alias_header_and_parameter_evidence(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    _write(
        root / "assigned.c",
        _source(
            "void assigned(int fd) {\n"
            "    time_t stamp = time(NULL);\n"
            "    ioctl(fd, SET_DEVICE_TIME, &stamp);\n"
            "}\n"
        ),
    )
    _write(
        root / "alias.c",
        _source(
            "typedef time_t device_time_t;\n"
            "void alias_fn(int fd) {\n"
            "    device_time_t stamp;\n"
            "    ioctl(fd, SET_DEVICE_TIME, &stamp);\n"
            "}\n"
        ),
    )
    _write(root / "time_alias.h", "#include <time.h>\ntypedef time_t device_time_t;\n")
    _write(
        root / "uses_header.c",
        '#include "time_alias.h"\n'
        + IOCTL_PROTO
        + "void header_fn(int fd) {\n"
        "    device_time_t stamp;\n"
        "    ioctl(fd, SET_DEVICE_TIME, &stamp);\n"
        "}\n",
    )
    _write(
        root / "param.c",
        _source(
            "void param_fn(int fd, time_t stamp) {\n"
            "    ioctl(fd, SET_DEVICE_TIME, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, _pipeline_obj = _scan(root, tmp_path)
    files = {hit["file"] for hit in _external(payload)}
    assert files == {"assigned.c", "alias.c", "uses_header.c", "param.c"}


def test_pointer_scalar_cast_and_unrelated_request(tmp_path: Path) -> None:
    root = tmp_path / "forms"
    _write(
        root / "forms.c",
        _source(
            "void forms(int fd) {\n"
            "    time_t stamp;\n"
            "    time_t *stamp_ptr;\n"
            "    ioctl(fd, REQUEST, stamp_ptr);\n"
            "    ioctl(fd, REQUEST, stamp);\n"
            "    ioctl(fd, REQUEST, (&stamp));\n"
            "    ioctl(fd, REQUEST, (void *)&stamp);\n"
            "    ioctl(fd, SET_DEVICE_MODE, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert len(hits) == 5
    assert {hit["line"] for hit in hits} == {6, 7, 8, 9, 10}


def test_known_time_bearing_type_and_cpp(tmp_path: Path) -> None:
    root = tmp_path / "types"
    _write(
        root / "known.c",
        _source(
            "void known(int fd) {\n"
            "    clock_t ticks;\n"
            "    ioctl(fd, REQUEST, &ticks);\n"
            "}\n"
        ),
    )
    _write(
        root / "ioctl.cpp",
        "#include <ctime>\n"
        'extern "C" int ioctl(int fd, unsigned long request, ...);\n'
        "void set_device_time(int fd) {\n"
        "    std::time_t timestamp;\n"
        "    ioctl(fd, SET_DEVICE_TIME, &timestamp);\n"
        "}\n",
    )
    payload, _out, _obj = _scan(root, tmp_path)
    assert {hit["file"] for hit in _external(payload)} == {"known.c", "ioctl.cpp"}


def test_both_conditional_branches_are_analyzed(tmp_path: Path) -> None:
    root = tmp_path / "conds"
    _write(
        root / "conds.c",
        _source(
            "void branches(int fd) {\n"
            "    time_t stamp;\n"
            "#if defined(PLATFORM_A)\n"
            "    ioctl(fd, REQUEST_A, &stamp);\n"
            "#else\n"
            "    ioctl(fd, REQUEST_B, &stamp);\n"
            "#endif\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    assert {hit["line"] for hit in _external(payload)} == {6, 8}


def test_conflicting_conditional_typedef_is_qualified(tmp_path: Path) -> None:
    root = tmp_path / "conflict"
    _write(
        root / "conflict.c",
        _source(
            "#if defined(USE_TIME)\n"
            "typedef time_t device_time_t;\n"
            "#else\n"
            "typedef int device_time_t;\n"
            "#endif\n"
            "void branch_types(int fd) {\n"
            "    device_time_t stamp;\n"
            "    ioctl(fd, SET_DEVICE_TIME, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert len(hits) == 1
    assert "not unconditional" in hits[0]["description"]
    assert "time_t stamp" not in hits[0]["description"]


@pytest.mark.parametrize(
    "body",
    [
        "void ordinary(int fd) {\n    int ordinary;\n    ioctl(fd, RTC_SET_TIME, &ordinary);\n}\n",
        "void absent(int fd) {\n    time_t stamp;\n    ioctl(fd, SET_DEVICE_TIME);\n}\n",
        "void integer_arg(int fd) {\n    time_t stamp;\n    ioctl(fd, SET_DEVICE_TIME, 4);\n}\n",
        "void null_arg(int fd) {\n    time_t stamp;\n    ioctl(fd, SET_DEVICE_TIME, NULL);\n}\n",
        "void null_ptr(int fd) {\n    time_t stamp;\n    ioctl(fd, SET_DEVICE_TIME, nullptr);\n}\n",
        "void plain_struct(int fd) {\n    struct plain { int value; } item;\n    ioctl(fd, SET_DEVICE_TIME, &item);\n}\n",
        "void fd_only(int fd, time_t stamp) {\n    int ordinary;\n    ioctl(stamp, SET_DEVICE_TIME, &ordinary);\n}\n",
        "void request_only(int fd, time_t stamp) {\n    int ordinary;\n    ioctl(fd, stamp, &ordinary);\n}\n",
        "void comment_only(int fd) {\n    time_t stamp;\n    ioctl(fd, SET_DEVICE_TIME, &ordinary); /* stamp */\n    int ordinary;\n}\n",
        'void string_only(int fd) {\n    time_t stamp;\n    ioctl(fd, SET_DEVICE_TIME, "stamp");\n}\n',
        "void longer(int fd) {\n    time_t stamp;\n    myioctl(fd, SET_DEVICE_TIME, &stamp);\n}\n",
        "void member(int fd, struct ops *vtable) {\n    time_t stamp;\n    vtable->ioctl(fd, SET_DEVICE_TIME, &stamp);\n}\n",
    ],
)
def test_false_positive_controls(tmp_path: Path, body: str) -> None:
    root = tmp_path / "neg"
    # The comment case references ordinary before declaration; keep a declaration.
    if "int ordinary;" not in body and "&ordinary" in body:
        body = body.replace("{\n", "{\n    int ordinary;\n", 1)
    _write(root / "neg.c", _source(body))
    payload, _out, _obj = _scan(root, tmp_path)
    assert _external(payload) == []


def test_comments_strings_macros_and_incomplete_calls(tmp_path: Path) -> None:
    root = tmp_path / "lexical"
    _write(
        root / "lexical.c",
        _source(
            "void lexical(int fd) {\n"
            "    time_t stamp;\n"
            "    /* ioctl(fd, SET_DEVICE_TIME, &stamp); */\n"
            '    const char *text = "ioctl(fd, SET_DEVICE_TIME, &stamp);";\n'
            "    ioctl(fd, SET_DEVICE_TIME,\n"
            "        &stamp);\n"
            "    ioctl(fd, SET_DEVICE_TIME, &stamp\n"
            "}\n"
            "#define CALL_IOCTL(fd) ioctl(fd, SET_DEVICE_TIME, &stamp)\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    assert _external(payload) == []


def test_scope_shadowing_and_translation_units(tmp_path: Path) -> None:
    root = tmp_path / "scope"
    _write(
        root / "shadow.c",
        _source(
            "void time_fn(int fd) {\n"
            "    time_t value;\n"
            "    ioctl(fd, REQUEST, &value);\n"
            "}\n"
            "void int_fn(int fd) {\n"
            "    int value;\n"
            "    ioctl(fd, REQUEST, &value);\n"
            "}\n"
            "void nested(int fd) {\n"
            "    time_t value;\n"
            "    {\n"
            "        int value;\n"
            "        ioctl(fd, REQUEST, &value);\n"
            "    }\n"
            "    ioctl(fd, REQUEST, &value);\n"
            "}\n"
            "void later(int fd) {\n"
            "    ioctl(fd, REQUEST, &late);\n"
            "    time_t late;\n"
            "}\n"
        ),
    )
    _write(
        root / "time_unit.c",
        _source(
            "typedef time_t shared_name_t;\n"
            "void time_unit(int fd) {\n"
            "    shared_name_t stamp;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    _write(
        root / "int_unit.c",
        "typedef int shared_name_t;\n"
        + IOCTL_PROTO
        + "void int_unit(int fd) {\n"
        "    shared_name_t stamp;\n"
        "    ioctl(fd, REQUEST, &stamp);\n"
        "}\n",
    )
    _write(
        root / "no_include.c",
        "typedef long device_time_t;\n"
        + IOCTL_PROTO
        + "void absent_header(int fd) {\n"
        "    device_time_t stamp;\n"
        "    ioctl(fd, REQUEST, &stamp);\n"
        "}\n",
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert {(hit["file"], hit["line"]) for hit in hits} == {
        ("shadow.c", 5),
        ("shadow.c", 17),
        ("time_unit.c", 6),
    }


def test_unsupported_complex_arguments_are_omitted(tmp_path: Path) -> None:
    root = tmp_path / "complex"
    _write(
        root / "complex.c",
        _source(
            "void complex_args(int fd) {\n"
            "    time_t stamp;\n"
            "    ioctl(fd, REQUEST, stamp.member);\n"
            "    ioctl(fd, REQUEST, stamp[0]);\n"
            "    ioctl(fd, REQUEST, get_stamp());\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    assert _external(payload) == []


def test_late_first_ioctl_match_is_analyzed(tmp_path: Path) -> None:
    root = tmp_path / "late"
    lead = "#include <time.h>\nvoid set_device_time(int fd) {\n    time_t timestamp;\n    "
    call = "ioctl(fd, SET_DEVICE_TIME, &timestamp);"
    text = lead + (" " * (FORMER_BOUNDARY - len(lead))) + call + "\n}\n"
    assert "ioctl" not in text[:FORMER_BOUNDARY]
    assert text.find(call) == FORMER_BOUNDARY
    _write(root / "late.c", text)
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert len(hits) == 1
    assert hits[0]["symbol"] == "ioctl"


def test_same_line_identity_and_mixed_calls(tmp_path: Path) -> None:
    root = tmp_path / "lines"
    _write(
        root / "two.c",
        _source(
            "void two(int fd) {\n"
            "    time_t start;\n"
            "    time_t end;\n"
            "    ioctl(fd, SET_TIME, &start); ioctl(fd, GET_TIME, &end);\n"
            "}\n"
        ),
    )
    _write(
        root / "mixed.c",
        _source(
            "void mixed(int fd) {\n"
            "    time_t stamp;\n"
            "    int ordinary;\n"
            "    ioctl(fd, SET_TIME, &stamp); ioctl(fd, OTHER, &ordinary);\n"
            "}\n"
        ),
    )
    _write(
        root / "with_printf.c",
        "#include <stdio.h>\n#include <time.h>\n"
        + IOCTL_PROTO
        + "void both(int fd) {\n"
        "    time_t stamp = time(NULL);\n"
        '    printf("%lld", stamp); ioctl(fd, SET_TIME, &stamp);\n'
        "}\n",
    )
    payload, _out, pipeline = _scan(root, tmp_path)
    two = [hit for hit in _external(payload) if hit["file"] == "two.c"]
    assert len(two) == 2
    assert two[0]["candidate_id"] != two[1]["candidate_id"]
    assert len({hit["candidate_id"] for hit in payload["candidates"]}) == len(
        payload["candidates"]
    )
    mixed = [hit for hit in _external(payload) if hit["file"] == "mixed.c"]
    assert len(mixed) == 1
    both = [hit for hit in _io(payload) if hit["file"] == "with_printf.c"]
    assert {hit["symbol"] for hit in both} == {"printf", "ioctl"}
    # Mixed categories on one line must not publish a single line-level record.
    line_keys = [
        key
        for key in pipeline.io_metadata_map
        if key.endswith("with_printf.c:6") or key.endswith("with_printf.c:6")
    ]
    assert not any(key.endswith("with_printf.c:6") for key in pipeline.io_metadata_map)


def test_unicode_columns_and_repeated_scan(tmp_path: Path) -> None:
    root = tmp_path / "unicode"
    line = "    /* α */ ioctl(fd, REQUEST, &stamp);\n"
    _write(
        root / "unicode.c",
        _source(
            "void uni(int fd) {\n"
            "    time_t stamp;\n"
            + line
            + "}\n"
        ),
    )
    payload, out, _obj = _scan(root, tmp_path)
    hit = _external(payload)[0]
    raw = (root / "unicode.c").read_text(encoding="utf-8").splitlines()[4]
    assert raw[hit["col_start"] : hit["col_end"]] == "ioctl"
    payload2, _out2, _obj2 = _scan(root, tmp_path / "again")
    assert [c["candidate_id"] for c in payload["candidates"]] == [
        c["candidate_id"] for c in payload2["candidates"]
    ]
    assert out.exists()


@pytest.mark.parametrize(
    "config_id",
    [
        "ilp32_signed_32bit",
        "ilp32_unsigned_32bit",
        "ilp32_signed_64bit",
        "lp64_signed_64bit",
    ],
)
def test_profiles_publish_review_candidates(
    tmp_path: Path, config_id: str
) -> None:
    root = tmp_path / config_id
    _write(
        root / "profile.c",
        _source(
            "void profile(int fd) {\n"
            "    time_t stamp;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, pipeline = _scan(
        root,
        tmp_path,
        environment_config_path=None,
        environment_config=config_id_to_env_json(config_id),
    )
    hits = _external(payload)
    assert len(hits) == 1
    env = config_id_to_env_json(config_id)
    meta = next(
        value
        for key, value in pipeline.io_metadata_map.items()
        if key.endswith(":medium:ioctl") or key.endswith(":ioctl")
    )
    # Prefer the precise record.
    precise = [
        value
        for key, value in pipeline.io_metadata_map.items()
        if ":ioctl" in key and key.count(":") >= 4
    ]
    meta = precise[0]
    assert meta["io_score"] == 7.0
    assert meta["abi_assumptions"]["time_t_size_bits"] == env["time_t_size_bits"]
    assert meta["abi_assumptions"]["time_t_signed"] == env["time_t_signed"]
    assert hits[0]["risk"] == "medium"


def test_omitted_environment_does_not_invent_abi(tmp_path: Path) -> None:
    root = tmp_path / "noenv"
    _write(
        root / "noenv.c",
        _source(
            "void noenv(int fd) {\n"
            "    time_t stamp;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, pipeline = _scan(
        root, tmp_path, environment_config_path=None
    )
    assert len(_external(payload)) == 1
    precise = [
        value
        for key, value in pipeline.io_metadata_map.items()
        if key.endswith(":ioctl") and key.count(":") >= 4
    ]
    assert precise[0]["abi_assumptions"] == {
        "hardware_model": "unknown",
        "time_t_size_bits": "unknown",
        "time_t_signed": "unknown",
    }


def test_formatted_and_raw_behavior_unchanged(tmp_path: Path) -> None:
    root = tmp_path / "preserve"
    _write(
        root / "printf_control.c",
        "#include <stdio.h>\n#include <time.h>\n"
        "void show_stamp(void) {\n"
        "    time_t stamp = time(NULL);\n"
        '    printf("%lld", stamp);\n'
        "}\n",
    )
    _write(
        root / "raw.c",
        "#include <unistd.h>\n#include <time.h>\n"
        "void send_stamp(int fd) {\n"
        "    time_t stamp = time(NULL);\n"
        "    write(fd, &stamp, sizeof(time_t));\n"
        "}\n",
    )
    payload, _out, _obj = _scan(root, tmp_path)
    io_hits = _io(payload)
    assert [hit["candidate_id"] for hit in io_hits] == [
        "printf_control.c:5:0:0:medium:printf"
    ]


def test_score_construction_uses_external_boundary_weight() -> None:
    env = json.loads(ENV_CONFIG.read_text(encoding="utf-8"))
    analyzer = IOBoundaryAnalyzer({}, {"time_t"}, env)
    score = analyzer.scoring_model.score_candidate(
        {"is_external_boundary": True},
        {
            "is_direct_time_t": True,
            "is_sizeof_time_t": False,
            "is_struct_with_time_field": False,
        },
        env,
    )
    assert score == 7.0
    assert analyzer.score_threshold == 6.0


def test_canonical_text_html_and_sarif(tmp_path: Path) -> None:
    root = tmp_path / "report"
    _write(
        root / "ioctl_decl.c",
        _source(
            "void set_device_time(int fd) {\n"
            "    time_t timestamp;\n"
            "    ioctl(fd, SET_DEVICE_TIME, &timestamp);\n"
            "}\n"
        ),
    )
    payload, out, _obj = _scan(root, tmp_path)
    digest_before = out.read_bytes()
    doc = load_scan_document(str(out))
    text = render_text(
        [],
        candidates=doc.candidates,
        has_candidate_section=True,
    )
    html = render_html(
        [],
        title="ioctl",
        group_by="file",
        candidates=doc.candidates,
        has_candidate_section=True,
    )
    assert "ioctl" in text
    assert "io_boundary" in text
    assert "ioctl" in html
    sarif_path = tmp_path / "out.sarif"
    write_sarif_document(
        load_scan_results_for_sarif(out), sarif_path, input_path=out
    )
    encoded = sarif_path.read_text(encoding="utf-8")
    ids = {c["candidate_id"] for c in payload["candidates"]}
    validate_encoded_sarif(
        encoded,
        expected_result_count=len(payload["candidates"]),
        expected_candidate_ids=ids,
    )
    sarif = json.loads(encoded)
    assert ids == {c["candidate_id"] for c in payload["candidates"]}
    message = sarif["runs"][0]["results"][0]["message"]["text"]
    assert "candidates for human review, not confirmed defects" in message
    assert "one_line_snippet" not in json.dumps(sarif["runs"][0]["results"][0])
    region = next(
        result["locations"][0]["physicalLocation"]["region"]
        for result in sarif["runs"][0]["results"]
        if result["properties"]["tacsCandidateId"].endswith(":ioctl")
    )
    assert region["startColumn"] == 5
    assert region["endColumn"] == 10
    assert out.read_bytes() == digest_before


def test_fail_closed_identity_conflict_still_raises() -> None:
    left = Candidate(
        file="a.c",
        line=1,
        symbol="ioctl",
        one_line_snippet="ioctl(fd, A, &t);",
        risk="medium",
        description="first",
        col_start=0,
        col_end=5,
        discovery_method="io_boundary",
    )
    right = left.model_copy(update={"description": "second"})
    with pytest.raises(CandidateProvenanceConflictError):
        dedupe_candidates([left, right])


def _one_external(tmp_path: Path, body: str, name: str = "case.c") -> dict:
    root = tmp_path / name.replace(".", "_")
    _write(root / name, _source(body))
    payload, _out, _pipeline_obj = _scan(root, tmp_path / f"session_{name}")
    return payload


def test_r01_initializer_commas_do_not_declare_names(tmp_path: Path) -> None:
    payload = _one_external(
        tmp_path,
        "void init_comma(int fd) {\n"
        "    int ordinary;\n"
        "    time_t stamp = make_time(1, ordinary);\n"
        "    ioctl(fd, REQUEST, &ordinary);\n"
        "}\n",
    )
    assert _external(payload) == []
    helper = analyze_external_interface_source(
        "void init_comma(int fd) {\n"
        "    int ordinary;\n"
        "    time_t stamp = make_time(1, ordinary);\n"
        "    ioctl(fd, REQUEST, &ordinary);\n"
        "}\n",
        aliases={},
    )
    assert helper == []


def test_r01_declaration_lists_and_shadowing(tmp_path: Path) -> None:
    root = tmp_path / "lists"
    _write(
        root / "lists.c",
        _source(
            "void lists(int fd) {\n"
            "    time_t a, b;\n"
            "    time_t *ptr, stamp;\n"
            "    time_t other, *ptr2;\n"
            "    ioctl(fd, REQUEST, &a);\n"
            "    ioctl(fd, REQUEST, &b);\n"
            "    ioctl(fd, REQUEST, ptr);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "    ioctl(fd, REQUEST, &other);\n"
            "    ioctl(fd, REQUEST, ptr2);\n"
            "}\n"
            "void shadowed(int fd) {\n"
            "    time_t stamp;\n"
            "    {\n"
            "        int first, stamp;\n"
            "        ioctl(fd, REQUEST, &stamp);\n"
            "    }\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert {(hit["line"], hit["function_id"]) for hit in hits} == {
        (7, "lists.c@lists:3-13"),
        (8, "lists.c@lists:3-13"),
        (9, "lists.c@lists:3-13"),
        (10, "lists.c@lists:3-13"),
        (11, "lists.c@lists:3-13"),
        (12, "lists.c@lists:3-13"),
        (20, "lists.c@shadowed:14-21"),
    }
    assert all(hit["symbol"] == "ioctl" for hit in hits)
    assert all(hit["candidate_id"].endswith(":medium:ioctl") for hit in hits)


def test_r02_pointer_forms_and_loop_scope(tmp_path: Path) -> None:
    root = tmp_path / "ptrs"
    _write(
        root / "ptrs.c",
        _source(
            "void forms(int fd) {\n"
            "    time_t* a;\n"
            "    time_t *b;\n"
            "    time_t * c;\n"
            "    ioctl(fd, REQUEST, a);\n"
            "    ioctl(fd, REQUEST, b);\n"
            "    ioctl(fd, REQUEST, c);\n"
            "}\n"
            "void shadow_ptr(int fd) {\n"
            "    time_t stamp;\n"
            "    {\n"
            "        int* stamp;\n"
            "        ioctl(fd, REQUEST, stamp);\n"
            "    }\n"
            "}\n"
            "void loop_scope(int fd) {\n"
            "    time_t stamp;\n"
            "    for (int stamp = 0; stamp < 10; ++stamp) {\n"
            "        ioctl(fd, REQUEST, &stamp);\n"
            "    }\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert {(hit["file"], hit["line"]) for hit in hits} == {
        ("ptrs.c", 7),
        ("ptrs.c", 8),
        ("ptrs.c", 9),
        ("ptrs.c", 23),
    }
    restored = next(hit for hit in hits if hit["line"] == 23)
    assert restored["col_start"] == 4
    assert restored["col_end"] == 9
    assert restored["candidate_id"] == "ptrs.c:23:4:9:medium:ioctl"
    assert "Evidence basis: declaration" in restored["description"]
    assert "Type evidence: time_t" in restored["description"]


def test_r02_local_typedef_shadows_translation_unit_alias(tmp_path: Path) -> None:
    root = tmp_path / "local_alias"
    _write(
        root / "local_alias.c",
        _source(
            "typedef time_t device_time_t;\n"
            "void local_shadow(int fd) {\n"
            "    typedef int device_time_t;\n"
            "    device_time_t stamp;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    assert _external(payload) == []


def test_r03_assignment_provenance(tmp_path: Path) -> None:
    root = tmp_path / "assign"
    _write(
        root / "member.c",
        _source(
            "void member(int fd) {\n"
            "    struct S { int stamp; } state;\n"
            "    state.stamp = time(NULL);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    _write(
        root / "status.c",
        _source(
            "void status_fn(int fd) {\n"
            "    struct timespec ts;\n"
            "    auto status = clock_gettime(CLOCK_REALTIME, &ts);\n"
            "    ioctl(fd, REQUEST, &status);\n"
            "}\n"
        ),
    )
    _write(
        root / "derived.c",
        _source(
            "void derived(int fd) {\n"
            "    long stamp = time(NULL);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
            "void later(int fd) {\n"
            "    long stamp;\n"
            "    stamp = time(NULL);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
            "void invalidated(int fd) {\n"
            "    long stamp = time(NULL);\n"
            "    stamp = 1;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert {(hit["file"], hit["line"]) for hit in hits} == {
        ("derived.c", 5),
        ("derived.c", 10),
    }
    for hit in hits:
        assert hit["symbol"] == "ioctl"
        assert hit["risk"] == "medium"
        assert "Evidence basis: assignment from time()" in hit["description"]
        assert "Declared type: long" in hit["description"]
        assert "Type evidence: time_t" not in hit["description"]
        assert REVIEW_REASON in hit["description"]


def test_r04_declarations_after_directives(tmp_path: Path) -> None:
    root = tmp_path / "dirs"
    _write(
        root / "dirs.c",
        _source(
            "void branches(int fd) {\n"
            "#if defined(PLATFORM_A)\n"
            "    time_t stamp;\n"
            "    ioctl(fd, REQUEST_A, &stamp);\n"
            "#else\n"
            "    time_t other;\n"
            "    ioctl(fd, REQUEST_B, &other);\n"
            "#endif\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert {hit["line"] for hit in hits} == {6, 9}
    assert all("Evidence basis: declaration" in hit["description"] for hit in hits)


def test_r04_mixed_header_alias_is_qualified(tmp_path: Path) -> None:
    root = tmp_path / "mixed_header"
    _write(
        root / "mixed.h",
        "#if defined(USE_TIME)\n"
        "typedef time_t device_time_t;\n"
        "#else\n"
        "typedef int device_time_t;\n"
        "#endif\n",
    )
    _write(
        root / "mixed.c",
        '#include "mixed.h"\n'
        + IOCTL_PROTO
        + "void mixed_header(int fd) {\n"
        "    device_time_t stamp;\n"
        "    ioctl(fd, REQUEST, &stamp);\n"
        "}\n",
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert len(hits) == 1
    assert hits[0]["candidate_id"] == "mixed.c:5:4:9:medium:ioctl"
    assert "not unconditional" in hits[0]["description"]
    assert CONDITIONAL_QUALIFIER.strip() in hits[0]["description"]


def test_r05_lexical_hardening(tmp_path: Path) -> None:
    root = tmp_path / "lex2"
    _write(
        root / "lex2.c",
        _source(
            "void lexical_more(int fd) {\n"
            "    time_t stamp;\n"
            "#define CALL_IOCTL() \\\n"
            "    ioctl(fd, REQUEST, &stamp)\n"
            "    // A continued comment \\\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            '    const char *text = "\\" ioctl(fd, REQUEST, &stamp);";\n'
            "    ioctl(, , &stamp);\n"
            "    ioctl(fd, REQUEST, &stamp];\n"
            "}\n"
        ),
    )
    _write(
        root / "raw.cpp",
        "#include <ctime>\n"
        'extern "C" int ioctl(int fd, unsigned long request, ...);\n'
        "void raw_fn(int fd) {\n"
        "    std::time_t stamp;\n"
        '    const char *text = R"(literal " ioctl(fd, REQUEST, &stamp); ")";\n'
        "    custom::time_t other;\n"
        "    ioctl(fd, REQUEST, &other);\n"
        "    ioctl(fd, REQUEST, &stamp);\n"
        "}\n",
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert [(hit["file"], hit["line"]) for hit in hits] == [("raw.cpp", 8)]
    assert hits[0]["candidate_id"] == "raw.cpp:8:4:9:medium:ioctl"


def test_r05_signature_policy_requires_dispatch() -> None:
    validate_external_interface_policy(["ioctl"])
    with pytest.raises(ValueError, match="xioctl"):
        validate_external_interface_policy(["ioctl", "xioctl"])


def test_r06_metadata_association_and_reuse(tmp_path: Path) -> None:
    root = tmp_path / "meta"
    _write(
        root / "two.c",
        _source(
            "void two(int fd) {\n"
            "    time_t start;\n"
            "    time_t end;\n"
            "    ioctl(fd, SET_TIME, &start); ioctl(fd, GET_TIME, &end);\n"
            "}\n"
        ),
    )
    _write(
        root / "mixed_fn.c",
        "#include <stdio.h>\n#include <time.h>\n"
        + IOCTL_PROTO
        + "void mixed_fn(int fd) {\n"
        "    time_t stamp = time(NULL);\n"
        '    printf("%lld", stamp);\n'
        "    ioctl(fd, SET_TIME, &stamp);\n"
        "}\n",
    )
    _write(
        root / "printf_only.c",
        "#include <stdio.h>\n#include <time.h>\n"
        "void show_stamp(void) {\n"
        "    time_t stamp = time(NULL);\n"
        '    printf("%lld", stamp);\n'
        "}\n",
    )
    payload, _out, pipeline = _scan(root, tmp_path)
    two = [hit for hit in _external(payload) if hit["file"] == "two.c"]
    assert len(two) == 2
    precise = {
        key: value
        for key, value in pipeline.io_metadata_map.items()
        if "two.c:" in key and key.count(":") >= 4
    }
    symbols = {tuple(value["affected_symbols"]) for value in precise.values()}
    assert symbols == {("start",), ("end",)}
    assert not any(key.endswith("two.c:6") for key in pipeline.io_metadata_map)

    mixed_findings = [
        finding
        for finding in payload["findings"]
        if finding["file"].endswith("mixed_fn.c")
    ]
    assert mixed_findings
    assert all(finding.get("io_category") is None for finding in mixed_findings)
    printf_finding = next(
        finding
        for finding in payload["findings"]
        if finding["file"].endswith("printf_only.c")
    )
    assert printf_finding["io_category"] == "formatted_io_mismatch"
    assert printf_finding["io_function"] == "printf"

    client = LLMClient.__new__(LLMClient)
    absolute = str((root / "two.c").resolve())
    candidates = [
        Candidate(
            file=absolute,
            line=hit["line"],
            symbol=hit["symbol"],
            one_line_snippet=hit["one_line_snippet"],
            risk=hit["risk"],
            description=hit["description"],
            col_start=hit["col_start"],
            col_end=hit["col_end"],
            discovery_method="io_boundary",
        )
        for hit in two
    ]
    facts = [
        LLMClient._candidate_facts(client, candidate, pipeline.io_metadata_map)
        for candidate in candidates
    ]
    assert facts[0]["io_boundary"]["reasoning"] != facts[1]["io_boundary"]["reasoning"]
    joined = facts[0]["io_boundary"]["reasoning"] + facts[1]["io_boundary"]["reasoning"]
    assert "start" in joined and "end" in joined

    reuse_root = tmp_path / "reuse"
    _write(
        reuse_root / "ordinary.c",
        "int ioctl(int fd, unsigned long request, ...);\n"
        "void ordinary(int fd) {\n"
        "    int n;\n"
        "    ioctl(fd, FIONREAD, &n);\n"
        "}\n",
    )
    pipeline.scan(
        root_path=str(reuse_root),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(tmp_path / "reuse_session"),
    )
    assert pipeline.io_metadata_map == {}
    del payload


def test_f01_assignment_requires_complete_time_value(tmp_path: Path) -> None:
    root = tmp_path / "f01"
    _write(
        root / "compare.c",
        _source(
            "void compare_gt(int fd) {\n"
            "    int success = time(NULL) > 0;\n"
            "    ioctl(fd, REQUEST, &success);\n"
            "}\n"
            "void compare_eq(int fd) {\n"
            "    int failed = time(NULL) == -1;\n"
            "    ioctl(fd, REQUEST, &failed);\n"
            "}\n"
            "void arith(int fd) {\n"
            "    long stamp = time(NULL) + 1;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
            "void pointer_cast(int fd) {\n"
            "    long *stamp = (long *)time(NULL);\n"
            "    ioctl(fd, REQUEST, stamp);\n"
            "}\n"
            "void lookalike(int fd) {\n"
            "    long stamp = mytime(NULL);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    _write(
        root / "positive.c",
        _source(
            "void initialized(int fd) {\n"
            "    long stamp = time(NULL);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
            "void assigned(int fd) {\n"
            "    long stamp;\n"
            "    stamp = time(NULL);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
            "void modified(int fd) {\n"
            "    long stamp = time(NULL);\n"
            "    stamp *= 0;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
            "void declared(int fd) {\n"
            "    time_t stamp = 0;\n"
            "    stamp = 1;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert {(hit["file"], hit["line"]) for hit in hits} == {
        ("positive.c", 5),
        ("positive.c", 10),
        ("positive.c", 20),
    }
    assigned = [hit for hit in hits if hit["line"] in {5, 10}]
    assert all("Evidence basis: assignment from time()" in hit["description"] for hit in assigned)
    declared = next(hit for hit in hits if hit["line"] == 20)
    assert "Evidence basis: declaration" in declared["description"]
    helper = analyze_external_interface_source(
        "void compare_gt(int fd) {\n"
        "    int success = time(NULL) > 0;\n"
        "    ioctl(fd, REQUEST, &success);\n"
        "}\n",
        aliases={},
    )
    assert helper == []


def test_f02_assignment_does_not_cross_conditional_boundaries(tmp_path: Path) -> None:
    root = tmp_path / "f02"
    _write(
        root / "exclusive.c",
        _source(
            "void exclusive(int fd) {\n"
            "    long stamp = 0;\n"
            "#if defined(PLATFORM_A)\n"
            "    stamp = time(NULL);\n"
            "#else\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "#endif\n"
            "}\n"
            "void same_branch(int fd) {\n"
            "    long stamp = 0;\n"
            "#if defined(PLATFORM_A)\n"
            "    stamp = time(NULL);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "#endif\n"
            "}\n"
            "void runtime_if(int fd, int ready) {\n"
            "    long stamp = 0;\n"
            "    if (ready) {\n"
            "        stamp = time(NULL);\n"
            "    }\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
            "void declared_branches(int fd) {\n"
            "#if defined(PLATFORM_A)\n"
            "    time_t stamp;\n"
            "    ioctl(fd, REQUEST_A, &stamp);\n"
            "#else\n"
            "    time_t stamp;\n"
            "    ioctl(fd, REQUEST_B, &stamp);\n"
            "#endif\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert {(hit["file"], hit["line"]) for hit in hits} == {
        ("exclusive.c", 15),
        ("exclusive.c", 28),
        ("exclusive.c", 31),
    }
    same = next(hit for hit in hits if hit["line"] == 15)
    assert "Evidence basis: assignment from time()" in same["description"]
    declared = [hit for hit in hits if hit["line"] in {28, 31}]
    assert all("Evidence basis: declaration" in hit["description"] for hit in declared)


def test_f03_unsupported_scope_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "f03"
    _write(
        root / "loop.c",
        _source(
            "void unbraced_loop(int fd) {\n"
            "    time_t stamp;\n"
            "    for (int stamp = 0; stamp < 10; ++stamp)\n"
            "        ioctl(fd, REQUEST, &stamp);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    _write(
        root / "ref.cpp",
        "#include <ctime>\n"
        'extern "C" int ioctl(int fd, unsigned long request, ...);\n'
        "void reference_shadow(int fd, int ordinary) {\n"
        "    time_t stamp;\n"
        "    {\n"
        "        int &stamp = ordinary;\n"
        "        ioctl(fd, REQUEST, &stamp);\n"
        "    }\n"
        "    ioctl(fd, REQUEST, &stamp);\n"
        "}\n",
    )
    _write(
        root / "typedefs.c",
        _source(
            "void pointer_alias(int fd) {\n"
            "    typedef time_t *time_ptr_t;\n"
            "    time_ptr_t stamp;\n"
            "    ioctl(fd, REQUEST, stamp);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
            "void later_alias(int fd) {\n"
            "    stamp_t early;\n"
            "    typedef time_t stamp_t;\n"
            "    stamp_t stamp;\n"
            "    ioctl(fd, REQUEST, &early);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
            "void scoped_alias(int fd) {\n"
            "    {\n"
            "        typedef time_t inner_t;\n"
            "        inner_t stamp;\n"
            "        ioctl(fd, REQUEST, &stamp);\n"
            "    }\n"
            "    inner_t other;\n"
            "    ioctl(fd, REQUEST, &other);\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert {(hit["file"], hit["line"], hit["function_id"]) for hit in hits} == {
        ("loop.c", 7, "loop.c@unbraced_loop:3-8"),
        ("ref.cpp", 9, "ref.cpp@reference_shadow:3-10"),
        ("typedefs.c", 6, "typedefs.c@pointer_alias:3-8"),
        ("typedefs.c", 14, "typedefs.c@later_alias:9-15"),
        ("typedefs.c", 20, "typedefs.c@scoped_alias:16-24"),
    }
    pointer = next(hit for hit in hits if hit["file"] == "typedefs.c" and hit["line"] == 6)
    assert pointer["candidate_id"] == "typedefs.c:6:4:9:medium:ioctl"


def test_f04_metadata_stays_with_the_intended_candidate(tmp_path: Path) -> None:
    root = tmp_path / "f04"
    _write(
        root / "same_line.c",
        "#include <time.h>\n"
        + IOCTL_PROTO
        + "void same_line(int fd) {\n"
        "    time_t stamp;\n"
        "    clock(); ioctl(fd, REQUEST, &stamp);\n"
        "}\n",
    )
    _write(
        root / "dir_a" / "shared.c",
        _source(
            "void left(int fd) {\n"
            "    time_t stamp;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    _write(
        root / "dir_b" / "shared.c",
        _source(
            "void right(int fd) {\n"
            "    int stamp;\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, pipeline = _scan(root, tmp_path)
    catalog = [
        candidate
        for candidate in payload["candidates"]
        if candidate["file"].endswith("same_line.c")
        and candidate["symbol"] == "clock"
    ]
    ioctl = [
        candidate
        for candidate in _external(payload)
        if candidate["file"].endswith("same_line.c")
    ]
    assert catalog and ioctl
    assert catalog[0]["line"] == ioctl[0]["line"]
    client = LLMClient.__new__(LLMClient)
    catalog_facts = LLMClient._candidate_facts(
        client,
        Candidate(
            file=str((root / "same_line.c").resolve()),
            line=catalog[0]["line"],
            symbol=catalog[0]["symbol"],
            one_line_snippet=catalog[0]["one_line_snippet"],
            risk=catalog[0]["risk"],
            description=catalog[0]["description"],
            col_start=catalog[0]["col_start"],
            col_end=catalog[0]["col_end"],
            discovery_method=catalog[0].get("discovery_method"),
            symbol_role=catalog[0].get("symbol_role"),
        ),
        pipeline.io_metadata_map,
    )
    ioctl_facts = LLMClient._candidate_facts(
        client,
        Candidate(
            file=str((root / "same_line.c").resolve()),
            line=ioctl[0]["line"],
            symbol=ioctl[0]["symbol"],
            one_line_snippet=ioctl[0]["one_line_snippet"],
            risk=ioctl[0]["risk"],
            description=ioctl[0]["description"],
            col_start=ioctl[0]["col_start"],
            col_end=ioctl[0]["col_end"],
            discovery_method="io_boundary",
            symbol_role=ioctl[0]["symbol_role"],
        ),
        pipeline.io_metadata_map,
    )
    assert "io_boundary" not in catalog_facts
    assert ioctl_facts["io_boundary"]["io_category"] == "external_interface_risk"

    left = next(hit for hit in _external(payload) if hit["file"].endswith("dir_a/shared.c"))
    assert left["line"] == 5
    assert not any(
        hit["file"].endswith("dir_b/shared.c") for hit in _external(payload)
    )
    left_records = pipeline._line_io_records(str(root / "dir_a" / "shared.c"), 5)
    right_records = pipeline._line_io_records(str(root / "dir_b" / "shared.c"), 5)
    assert left_records and left_records[0]["io_category"] == "external_interface_risk"
    assert right_records == []

    precise = {
        "sample.c:10:4:9:ioctl": {
            "io_category": "external_interface_risk",
            "io_function": "ioctl",
            "reasoning": "precise",
        },
        "sample.c:10": {
            "io_category": "external_interface_risk",
            "io_function": "ioctl",
            "reasoning": "legacy",
        },
        "legacy.c:4": {
            "io_category": "formatted_io_mismatch",
            "io_function": "printf",
            "reasoning": "legacy-only",
        },
        "broken:key": {"io_category": "unknown"},
    }
    pipeline.io_metadata_map = precise
    pipeline._io_line_index = None
    records = pipeline._iter_io_migration_records()
    assert {(file_path, line_num, meta["reasoning"]) for file_path, line_num, meta in records} == {
        ("sample.c", 10, "precise"),
        ("legacy.c", 4, "legacy-only"),
    }

    migration = _pipeline(
        migration_mode=True,
        migration_from_config_path=str(
            REPO / "tests" / "patterns" / "env_configs" / "ilp32_signed_32bit.json"
        ),
        migration_to_config_path=str(
            REPO / "tests" / "patterns" / "env_configs" / "ilp32_signed_64bit.json"
        ),
    )
    migration.scan(
        root_path=str(root / "dir_a"),
        rules_path=str(RULES),
        include_patterns=["**/*.c"],
        exclude_patterns=[],
        min_risk="medium",
        session_dir=str(tmp_path / "migration_session"),
    )
    parsed = [
        migration._parse_io_metadata_key(key)
        for key in migration.io_metadata_map
    ]
    assert any(item is not None and item[2] for item in parsed)
    assert migration._iter_io_migration_records()


def test_p01_boolean_conversion_does_not_establish_assignment(tmp_path: Path) -> None:
    root = tmp_path / "p01"
    _write(
        root / "boolean.cpp",
        "#include <ctime>\n"
        'extern "C" int ioctl(int fd, unsigned long request, ...);\n'
        "void bool_dest(int fd) {\n"
        "    bool success = time(NULL);\n"
        "    ioctl(fd, REQUEST, &success);\n"
        "}\n"
        "void bool_cast(int fd) {\n"
        "    int success = (bool)time(NULL);\n"
        "    ioctl(fd, REQUEST, &success);\n"
        "}\n",
    )
    _write(
        root / "boolean.c",
        _source(
            "void c_bool_dest(int fd) {\n"
            "    _Bool success = time(NULL);\n"
            "    ioctl(fd, REQUEST, &success);\n"
            "}\n"
            "void c_bool_cast(int fd) {\n"
            "    int success = (_Bool)time(NULL);\n"
            "    ioctl(fd, REQUEST, &success);\n"
            "}\n"
            "void preserved(int fd) {\n"
            "    long stamp = time(NULL);\n"
            "    ioctl(fd, REQUEST, &stamp);\n"
            "}\n"
        ),
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert [(hit["file"], hit["line"]) for hit in hits] == [("boolean.c", 13)]
    assert "Evidence basis: assignment from time()" in hits[0]["description"]
    assert analyze_external_interface_source(
        "void bool_dest(int fd) {\n"
        "    bool success = time(NULL);\n"
        "    ioctl(fd, REQUEST, &success);\n"
        "}\n",
        aliases={},
    ) == []


def test_p02_header_pointer_typedef_keeps_pointer_shape(tmp_path: Path) -> None:
    root = tmp_path / "p02"
    _write(root / "time_ptr.h", "#include <time.h>\ntypedef time_t *time_ptr_t;\n")
    _write(
        root / "use.c",
        '#include "time_ptr.h"\n'
        + IOCTL_PROTO
        + "void use_header_ptr(int fd) {\n"
        "    time_ptr_t stamp;\n"
        "    ioctl(fd, REQUEST, stamp);\n"
        "    ioctl(fd, REQUEST, &stamp);\n"
        "}\n",
    )
    payload, _out, _obj = _scan(root, tmp_path)
    hits = _external(payload)
    assert [(hit["file"], hit["line"], hit["function_id"]) for hit in hits] == [
        ("use.c", 5, "use.c@use_header_ptr:3-7"),
    ]
    assert hits[0]["candidate_id"] == "use.c:5:4:9:medium:ioctl"
    assert "Type evidence: time_ptr_t" in hits[0]["description"]


def test_bounded_description_keeps_conditional_qualifier() -> None:
    from tacs.core.external_interface import TimeEvidence, _describe

    evidence = TimeEvidence(
        name="stamp",
        type_text="device_time_t",
        pointer=False,
        conditional=True,
        basis="declaration",
        declared_type="device_time_t",
    )
    description = _describe("s" * 200, evidence, "R" * 80)
    assert len(description) <= 500
    assert description.startswith(REVIEW_REASON)
    assert CONDITIONAL_QUALIFIER in description
    assert "defective" not in description.lower()
