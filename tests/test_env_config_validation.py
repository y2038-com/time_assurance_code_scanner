# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Issue #75: scanner environment validation matches the published schema."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from envui.cli.derive_fields import FieldDeriver
from tacs.batch_scan_repos import VALID_CONFIG_IDS, _config_id_to_env_json
from tacs.cli import app
from tacs.core.env_config_validation import (
    EnvironmentConfigValidationError,
    prepare_environment_config,
)
from tacs.core.io_boundary_analyzer import IOBoundaryAnalyzer
from tacs.core.io_format_parser import FormatSpecifierParser
from tacs.core.local_narrowing_scanner import resolve_type_repr
from tacs.core.pipeline import EnvironmentConfigError, ScanningPipeline

SCANNER = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "tacs"
    / "python"
    / "y2038scan_fast_json_group.py"
)
REPO = Path(__file__).resolve().parents[1]


def _complete(**overrides):
    config = {
        "hardware_model": "ILP32",
        "time_t_size_bits": 32,
        "time_t_signed": "signed",
        "time64_functions_available": None,
        "d_time_bits_supported": None,
        "d_time_bits_setting": "unknown",
        "c_library": "other",
        "c_library_other_text": "unspecified test target",
        "scenario_hint": "ILP32-32bit-signed-time64_unknown",
        "mitigation_path": "upgrade_env",
    }
    config.update(overrides)
    return config


def _write(tmp_path: Path, config: dict) -> Path:
    path = tmp_path / "env.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    return path


def _pipeline(path: Path, **kwargs) -> ScanningPipeline:
    options = {
        "scanner_path": str(SCANNER),
        "llm_type": "none",
        "model": "none",
        "environment_config_path": str(path),
    }
    options.update(kwargs)
    return ScanningPipeline(**options)


def test_canonical_config_is_accepted_and_recorded(tmp_path: Path) -> None:
    pipeline = _pipeline(_write(tmp_path, _complete()))
    recorded = pipeline.environment_config
    assert recorded["config_id"] == "ilp32_signed_32bit"
    assert recorded["hardware_model"] == "ILP32"
    assert recorded["time_t_signed"] == "signed"
    assert recorded["time_t_size_bits"] == 32
    assert type(recorded["time_t_size_bits"]) is int


@pytest.mark.parametrize("width", [32.0, 64.0])
def test_integral_float_width_is_normalized(tmp_path: Path, width: float) -> None:
    signed = "signed"
    hint = (
        "ILP32-32bit-signed-time64_unknown"
        if width == 32.0
        else "ILP32-64bit-N/A"
    )
    mitigation = "upgrade_env" if width == 32.0 else None
    config = _complete(
        time_t_size_bits=width,
        time_t_signed=signed,
        scenario_hint=hint,
        mitigation_path=mitigation,
    )
    effective = prepare_environment_config(config)
    assert effective["time_t_size_bits"] == int(width)
    assert type(effective["time_t_size_bits"]) is int
    pipeline = _pipeline(_write(tmp_path, config))
    assert pipeline.environment_config["time_t_size_bits"] == int(width)
    assert pipeline.io_analyzer.time_t_size == int(width)


@pytest.mark.parametrize(
    "overrides, field",
    [
        ({"hardware_model": "ilp32"}, "hardware_model"),
        ({"time_t_signed": "Unsigned"}, "time_t_signed"),
        ({"time_t_signed": "Signed"}, "time_t_signed"),
        ({"time_t_size_bits": "32"}, "time_t_size_bits"),
        ({"time_t_size_bits": True}, "time_t_size_bits"),
        ({"time_t_size_bits": 32.5}, "time_t_size_bits"),
        ({"time_t_size_bits": 16}, "time_t_size_bits"),
        ({"hardware_model": None}, "hardware_model"),
        ({"time_t_signed": None}, "time_t_signed"),
        ({"c_library": "uclibc"}, "c_library"),
        ({"mitigation_path": None}, "mitigation_path"),
        ({"d_time_bits_supported": False, "d_time_bits_setting": "unknown"}, "d_time_bits_setting"),
    ],
)
def test_invalid_supplied_config_is_rejected(tmp_path: Path, overrides, field) -> None:
    path = _write(tmp_path, _complete(**overrides))
    with pytest.raises(EnvironmentConfigError, match=field):
        _pipeline(path)


def test_abi_only_fragment_is_rejected(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        {
            "hardware_model": "ILP32",
            "time_t_size_bits": 32,
            "time_t_signed": "signed",
        },
    )
    with pytest.raises(EnvironmentConfigError, match="required"):
        _pipeline(path)


def test_phase_1b_null_mitigation_is_rejected_by_the_scanner(tmp_path: Path) -> None:
    config = json.loads(
        (REPO / "configs/ci.ilp32_signed_32bit.env_config.json").read_text(encoding="utf-8")
    )
    config["mitigation_path"] = None
    with pytest.raises(EnvironmentConfigError, match="mitigation_path"):
        _pipeline(_write(tmp_path, config))


def test_omitted_or_contradictory_hint_does_not_waive_mitigation() -> None:
    omitted = _complete(mitigation_path=None)
    del omitted["scenario_hint"]
    with pytest.raises(EnvironmentConfigValidationError, match="mitigation_path"):
        prepare_environment_config(omitted)

    contradictory = _complete(
        scenario_hint="LP64-64bit-N/A",
        mitigation_path=None,
    )
    with pytest.raises(EnvironmentConfigValidationError, match="mitigation_path"):
        prepare_environment_config(contradictory)


def test_contradictory_hint_is_rejected_even_with_mitigation() -> None:
    config = _complete(scenario_hint="ILP32-32bit-unsigned-time64_unknown")
    with pytest.raises(EnvironmentConfigValidationError, match="scenario_hint"):
        prepare_environment_config(config)


def test_legacy_hint_forms_remain_valid() -> None:
    lp64 = _complete(
        hardware_model="LP64",
        time_t_size_bits=64,
        time_t_signed="signed",
        scenario_hint="LP64-64bit-N/A",
        mitigation_path=None,
    )
    assert prepare_environment_config(lp64)["scenario_hint"] == "LP64-64bit-N/A"

    trailing = _complete(scenario_hint="ILP32-32bit-signed-time64_unknown-N/A")
    assert prepare_environment_config(trailing)["config_id"] == "ilp32_signed_32bit"


def test_omitted_hint_is_derived_on_the_effective_config() -> None:
    config = _complete()
    del config["scenario_hint"]
    effective = prepare_environment_config(config)
    assert effective["scenario_hint"] == "ILP32-32bit-signed-time64_unknown"


def test_additional_properties_are_preserved() -> None:
    config = _complete(vendor_note="keep")
    effective = prepare_environment_config(config)
    assert effective["vendor_note"] == "keep"


def test_conflicting_config_id_is_rejected() -> None:
    config = _complete(config_id="lp64_signed_64bit")
    with pytest.raises(EnvironmentConfigValidationError, match="config_id"):
        prepare_environment_config(config)


def test_matching_config_id_is_accepted() -> None:
    config = _complete(config_id="ilp32_signed_32bit")
    assert prepare_environment_config(config)["config_id"] == "ilp32_signed_32bit"


@pytest.mark.parametrize("config_id", sorted(VALID_CONFIG_IDS))
def test_generated_profiles_pass_the_effective_contract(config_id: str) -> None:
    effective = prepare_environment_config(_config_id_to_env_json(config_id))
    assert effective["config_id"] == config_id
    assert effective["time64_functions_available"] is None
    assert effective["d_time_bits_setting"] == "unknown"


def test_unsigned_analysis_uses_canonical_unsigned(tmp_path: Path) -> None:
    config = _complete(
        time_t_signed="unsigned",
        scenario_hint="ILP32-32bit-unsigned-time64_unknown",
        mitigation_path="upgrade_env",
    )
    pipeline = _pipeline(_write(tmp_path, config))
    assert pipeline.environment_config["time_t_signed"] == "unsigned"
    resolved = resolve_type_repr("time_t", environment_config=pipeline.environment_config)
    assert resolved.signedness == "unsigned"
    assert pipeline.io_analyzer.time_t_signed == "unsigned"


def test_ilp32_and_lp64_format_widths(tmp_path: Path) -> None:
    ilp32 = _pipeline(_write(tmp_path, _complete())).environment_config
    lp64_path = tmp_path / "lp64.json"
    lp64_path.write_text(
        json.dumps(
            _complete(
                hardware_model="LP64",
                time_t_size_bits=32,
                scenario_hint="LP64-32bit-signed-time64_unknown",
                mitigation_path=None,
            )
        ),
        encoding="utf-8",
    )
    lp64 = _pipeline(lp64_path).environment_config
    assert FormatSpecifierParser(ilp32).spec_widths["%ld"] == 32
    assert FormatSpecifierParser(lp64).spec_widths["%ld"] == 64


def test_io_candidate_follows_canonical_abi(tmp_path: Path) -> None:
    source = tmp_path / "io.c"
    source.write_text(
        '#include <stdio.h>\n#include <time.h>\n'
        'void show(void) { time_t now = 0; printf("%ld\\n", now); }\n',
        encoding="utf-8",
    )

    def hits(config: dict) -> list:
        analyzer = IOBoundaryAnalyzer(
            time_t_aliases={},
            time_bearing_symbols=set(),
            environment_config=config,
            enable_io_analysis=True,
            score_threshold=0.0,
        )
        analyzer.update_time_context(
            time_t_aliases={},
            time_bearing_symbols=set(),
            time_function_assignments={str(source): {"now"}},
        )
        return analyzer._analyze_file(str(source))

    ilp32_hits = hits(prepare_environment_config(_complete()))
    lp64_hits = hits(
        prepare_environment_config(
            _complete(
                hardware_model="LP64",
                time_t_size_bits=32,
                scenario_hint="LP64-32bit-signed-time64_unknown",
                mitigation_path=None,
            )
        )
    )
    assert ilp32_hits == []
    assert lp64_hits, "LP64 %ld is 64 bits and must not match a 32-bit time_t"


def test_lp64_32bit_deriver_does_not_emit_a_64bit_hint() -> None:
    hint = FieldDeriver()._derive_scenario_hint(
        {
            "hardware_model": "LP64",
            "time_t_size_bits": 32,
            "time_t_signed": "signed",
            "time64_functions_available": False,
        }
    )
    assert hint == "LP64-32bit-signed-time64_no"


def test_invalid_config_fails_before_provider_client(tmp_path: Path, monkeypatch) -> None:
    constructed = {"count": 0}

    def boom(*_args, **_kwargs):
        constructed["count"] += 1
        raise AssertionError("provider client must not be constructed")

    monkeypatch.setattr("tacs.core.pipeline.create_llm_client", boom)
    monkeypatch.setattr(
        "tacs.core.function_llm_client.FunctionLLMClient",
        boom,
    )
    path = _write(tmp_path, _complete(time_t_signed="Unsigned"))
    with pytest.raises(EnvironmentConfigError, match="time_t_signed"):
        ScanningPipeline(
            scanner_path=str(SCANNER),
            llm_type="openai",
            model="gpt-test",
            environment_config_path=str(path),
            function_first=True,
        )
    assert constructed["count"] == 0


def test_cli_rejects_unsigned_case_without_writing_findings(tmp_path: Path) -> None:
    root = tmp_path / "src"
    root.mkdir()
    (root / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    env = _write(tmp_path, _complete(time_t_signed="Unsigned"))
    out = tmp_path / "out.json"
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--root",
            str(root),
            "--rules",
            str(REPO / "src/tacs/rules/y2038_sample_rules.json"),
            "--llm",
            "none",
            "--out",
            str(out),
            "--env-config",
            str(env),
            "--log-level",
            "ERROR",
        ],
    )
    assert result.exit_code == 1
    assert not out.exists()
    combined = result.output + (result.stderr or "")
    assert "time_t_signed" in combined
    assert "Traceback" not in combined


def test_omitted_config_still_scans_without_an_environment(tmp_path: Path) -> None:
    pipeline = ScanningPipeline(
        scanner_path=str(SCANNER),
        llm_type="none",
        model="none",
        environment_config_path=None,
    )
    assert pipeline.environment_config is None


def _cli_scan(tmp_path: Path, env_path: Path, out: Path):
    root = tmp_path / "src"
    root.mkdir(exist_ok=True)
    (root / "a.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    return CliRunner().invoke(
        app,
        [
            "scan",
            "--root",
            str(root),
            "--rules",
            str(REPO / "src/tacs/rules/y2038_sample_rules.json"),
            "--llm",
            "none",
            "--out",
            str(out),
            "--env-config",
            str(env_path),
            "--log-level",
            "ERROR",
        ],
    )


@pytest.mark.parametrize(
    "name, contents",
    [
        ("empty-object.json", "{}"),
        ("null.json", "null"),
        ("array.json", "[]"),
        ("empty-array-object.json", "[]"),
        ("empty-file.json", ""),
        ("malformed.json", "{oops"),
        ("missing-fields.json", '{"hardware_model": "ILP32"}'),
    ],
)
def test_invalid_supplied_documents_fail_closed(
    tmp_path: Path, name: str, contents: str
) -> None:
    env = tmp_path / name
    env.write_text(contents, encoding="utf-8")
    out = tmp_path / "out.json"
    result = _cli_scan(tmp_path, env, out)
    combined = result.output + (result.stderr or "")
    assert result.exit_code == 1
    assert not out.exists()
    assert "Traceback" not in combined
    assert "environment" in combined.lower() or "config" in combined.lower()


def test_empty_object_does_not_construct_a_provider_client(
    tmp_path: Path, monkeypatch
) -> None:
    constructed = {"count": 0}

    def boom(*_args, **_kwargs):
        constructed["count"] += 1
        raise AssertionError("provider client must not be constructed")

    monkeypatch.setattr("tacs.core.pipeline.create_llm_client", boom)
    monkeypatch.setattr("tacs.core.function_llm_client.FunctionLLMClient", boom)
    path = tmp_path / "empty.json"
    path.write_text("{}", encoding="utf-8")
    with pytest.raises(EnvironmentConfigError):
        ScanningPipeline(
            scanner_path=str(SCANNER),
            llm_type="openai",
            model="gpt-test",
            environment_config_path=str(path),
            function_first=True,
        )
    assert constructed["count"] == 0


@pytest.mark.parametrize(
    "hint",
    [
        "ILP32-32bit-signed-time64_unknown",
        "ILP32-32bit-signed-time64_unknown-N/A",
        "LP64-64bit-N/A",
    ],
)
def test_valid_hint_forms_remain_accepted(hint: str) -> None:
    if hint.startswith("LP64"):
        config = _complete(
            hardware_model="LP64",
            time_t_size_bits=64,
            scenario_hint=hint,
            mitigation_path=None,
        )
    else:
        config = _complete(scenario_hint=hint)
    assert prepare_environment_config(config)["scenario_hint"] == hint


@pytest.mark.parametrize(
    "hint",
    [
        "ILP32-32bit-signed-time64_unknown\n",
        "LP64-64bit-N/A\n",
        "ILP32-32bit-signed-time64_unknown\r",
        "ILP32-32bit-signed-time64_unknown ",
        "ILP32-32bit-signed-time64_unknown\t",
        "ILP32-32bit-signed-time64_unknown-extra",
        "LP64-64bit-N/A\n",
    ],
)
def test_hint_suffixes_are_rejected(hint: str) -> None:
    config = _complete(scenario_hint=hint)
    if hint.startswith("LP64"):
        config = _complete(
            hardware_model="LP64",
            time_t_size_bits=64,
            scenario_hint=hint,
            mitigation_path=None,
        )
    with pytest.raises(EnvironmentConfigValidationError, match="scenario_hint"):
        prepare_environment_config(config)


def test_contradictory_hint_with_trailing_newline_is_rejected() -> None:
    config = _complete(scenario_hint="LP64-64bit-N/A\n")
    with pytest.raises(EnvironmentConfigValidationError, match="scenario_hint"):
        prepare_environment_config(config)


@pytest.mark.parametrize(
    "text",
    [None, "", "   ", 12],
)
def test_other_library_description_must_be_nonblank(text) -> None:
    config = _complete(c_library_other_text=text)
    with pytest.raises(EnvironmentConfigValidationError, match="c_library_other_text"):
        prepare_environment_config(config)


def test_missing_other_library_description_is_rejected() -> None:
    config = _complete()
    del config["c_library_other_text"]
    with pytest.raises(EnvironmentConfigValidationError, match="c_library_other_text"):
        prepare_environment_config(config)


def test_nonblank_other_library_description_is_accepted() -> None:
    config = _complete(c_library_other_text="unspecified (derived from config id)")
    effective = prepare_environment_config(config)
    assert effective["c_library_other_text"] == "unspecified (derived from config id)"


def test_generated_profile_placeholder_remains_valid() -> None:
    from tacs.batch_scan_repos import _config_id_to_env_json

    effective = prepare_environment_config(_config_id_to_env_json("ilp32_signed_32bit"))
    assert effective["c_library_other_text"] == "unspecified (derived from config id)"


@pytest.mark.parametrize(
    "literal",
    ["NaN", "Infinity", "-Infinity", "1e400", "-1e400"],
)
def test_nonfinite_numbers_are_rejected_at_load(tmp_path: Path, literal: str) -> None:
    from tacs.core.env_config_validation import load_environment_config_file

    config = _complete()
    path = tmp_path / "nonfinite.json"
    raw = json.dumps(config)
    path.write_text(raw[:-1] + f', "vendor_metric": {literal}}}', encoding="utf-8")
    with pytest.raises(EnvironmentConfigValidationError, match="non-finite"):
        load_environment_config_file(str(path))


def test_nested_nonfinite_additional_property_is_rejected() -> None:
    config = _complete(vendor={"samples": [1.0, float("inf")]})
    with pytest.raises(EnvironmentConfigValidationError, match="finite"):
        prepare_environment_config(config)


def test_finite_additional_number_is_preserved() -> None:
    config = _complete(vendor_metric=1.5)
    effective = prepare_environment_config(config)
    assert effective["vendor_metric"] == 1.5


@pytest.mark.parametrize("width", [32.0, 64.0])
def test_integral_widths_remain_finite_and_normalized(width: float) -> None:
    hint = "ILP32-32bit-signed-time64_unknown" if width == 32.0 else "ILP32-64bit-N/A"
    mitigation = "upgrade_env" if width == 32.0 else None
    effective = prepare_environment_config(
        _complete(time_t_size_bits=width, scenario_hint=hint, mitigation_path=mitigation)
    )
    assert effective["time_t_size_bits"] == int(width)


@pytest.mark.parametrize(
    "config_id",
    [None, "", 12, "lp64_signed_64bit", "not_a_profile"],
)
def test_invalid_supplied_config_id_is_rejected(config_id) -> None:
    config = _complete(config_id=config_id)
    with pytest.raises(EnvironmentConfigValidationError, match="config_id"):
        prepare_environment_config(config)


def test_omitted_config_id_is_derived() -> None:
    config = _complete()
    assert "config_id" not in config
    assert prepare_environment_config(config)["config_id"] == "ilp32_signed_32bit"


CANARY = "CANARY_SECRET_sk_live_9f3a"


def test_cli_diagnostics_do_not_repeat_sensitive_values(tmp_path: Path) -> None:
    config = _complete(
        hardware_model=CANARY,
        notes=CANARY,
        toolchain_flags=[CANARY],
        c_library_other_text=CANARY,
    )
    # Keep the document invalid for a reason other than the canary text itself
    # being a library description: the hardware model and flag are invalid.
    env = _write(tmp_path, config)
    out = tmp_path / "out.json"
    result = _cli_scan(tmp_path, env, out)
    combined = result.output + (result.stderr or "")
    assert result.exit_code == 1
    assert not out.exists()
    assert CANARY not in combined
    assert "hardware_model" in combined
    assert "Traceback" not in combined


def test_wizard_null_other_text_is_reported_not_raised() -> None:
    from envui.cli.validate_env import EnvironmentValidator

    ok, errors = EnvironmentValidator().validate(_complete(c_library_other_text=None))
    assert ok is False
    assert any("c_library_other_text" in error for error in errors)


def test_many_schema_errors_stay_bounded() -> None:
    from envui.cli.validate_env import EnvironmentValidator
    from tacs.core.env_config_validation import (
        _MAX_ERROR_LENGTH,
        _MAX_ERRORS,
        collect_environment_config_errors,
        environment_config_errors,
    )

    canary = "CANARY_SECRET_FLAG"
    config = _complete(
        toolchain_flags=[f"{canary}_{index}" for index in range(20)],
    )
    actual = collect_environment_config_errors(config)
    assert len(actual) > _MAX_ERRORS

    errors = environment_config_errors(config)
    omitted = len(actual) - _MAX_ERRORS
    assert len(errors) == _MAX_ERRORS + 1
    assert errors[-1] == (
        f"configuration: {omitted} additional validation errors omitted"
    )
    assert all(len(error) <= _MAX_ERROR_LENGTH for error in errors)
    assert all(canary not in error for error in errors)

    ok, wizard_errors = EnvironmentValidator().validate(config)
    assert ok is False
    assert len(wizard_errors) == _MAX_ERRORS + 1
    assert wizard_errors[-1].endswith("additional validation errors omitted")
    assert all(len(error) <= _MAX_ERROR_LENGTH for error in wizard_errors)
    assert all(canary not in error for error in wizard_errors)

    long_key = "vendor_" + ("x" * 300)
    long_errors = environment_config_errors(_complete(**{long_key: float("inf")}))
    assert long_errors
    assert all(len(error) <= _MAX_ERROR_LENGTH for error in long_errors)
    assert long_errors[0].endswith("...")
