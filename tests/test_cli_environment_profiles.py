# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Issue #74: built-in environment profile selection."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner

import tacs.batch_scan_repos as bsr
from tacs.cli import app
from tacs.core.config_validator import ConfigValidator
from tacs.core.env_config_validation import prepare_environment_config
from tacs.core.env_profiles import (
    PROFILE_LISTING_ORDER,
    VALID_CONFIG_IDS,
    UnknownConfigIdError,
    config_id_to_env_json,
    format_profile_listing,
    supported_config_ids,
    validated_profile_config,
)

REPO = Path(__file__).resolve().parents[1]
RULES = REPO / "src" / "tacs" / "rules" / "y2038_sample_rules.json"
SCANNER = REPO / "src" / "tacs" / "python" / "y2038scan_fast_json_group.py"


def _source_tree(tmp_path: Path) -> Path:
    root = tmp_path / "src"
    root.mkdir()
    (root / "sample.c").write_text(
        "#include <time.h>\n"
        "time_t captured(void) { return time(0); }\n"
        "long widened(void) { time_t t = time(0); return (long)t; }\n",
        encoding="utf-8",
    )
    return root


def _scan(tmp_path: Path, *extra: str, out_name: str = "findings.json"):
    out = tmp_path / out_name
    cwd = Path.cwd()
    try:
        # Keep scan-session artifacts inside the temporary directory.
        os.chdir(tmp_path)
        return _invoke_scan(tmp_path, extra, out)
    finally:
        os.chdir(cwd)


def _invoke_scan(tmp_path: Path, extra: tuple[str, ...], out: Path):
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--root",
            str(_source_tree(tmp_path) if not (tmp_path / "src").exists() else tmp_path / "src"),
            "--rules",
            str(RULES),
            "--llm",
            "none",
            "--out",
            str(out),
            *extra,
        ],
    )
    return result, out


def _write_repos(tmp_path: Path, override: str | None = None) -> Path:
    payload: dict = {"repo_url": "https://example.com/local/sample.git"}
    if override is not None:
        payload["scan_overrides"] = {"config_override": override}
    path = tmp_path / "repos.jsonl"
    path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
    return path


def _stub_repo(monkeypatch: pytest.MonkeyPatch, sample: Path) -> None:
    def fake_prepare(identity, repo_url: str) -> None:
        identity.cache_path.mkdir(parents=True, exist_ok=True)
        shutil.copytree(sample, identity.cache_path, dirs_exist_ok=True)

    monkeypatch.setattr(bsr, "_prepare_repo", fake_prepare)
    monkeypatch.setattr(bsr, "_resolve_ref", lambda repo, ref: ("master", "a" * 40, "master"))
    monkeypatch.setattr(bsr, "_checkout_clean", lambda repo, ref, sha: None)


def _batch(tmp_path: Path, repos_file: Path, *extra: str) -> int:
    cwd = Path.cwd()
    try:
        os.chdir(tmp_path)
        return _invoke_batch(tmp_path, repos_file, extra)
    finally:
        os.chdir(cwd)


def _invoke_batch(tmp_path: Path, repos_file: Path, extra: tuple[str, ...]) -> int:
    return bsr.main(
        [
            "--repos-file",
            str(repos_file),
            "--out-dir",
            str(tmp_path / "batch_out"),
            "--cache-dir",
            str(tmp_path / "cache"),
            "--llm",
            "none",
            "--log-level",
            "error",
            *extra,
        ]
    )


# --- Shared catalog and converter ------------------------------------------


def test_catalog_contains_exactly_the_eight_supported_ids() -> None:
    assert supported_config_ids() == PROFILE_LISTING_ORDER
    assert set(supported_config_ids()) == set(ConfigValidator.VALID_CONFIGS)
    assert VALID_CONFIG_IDS == frozenset(ConfigValidator.VALID_CONFIGS)
    assert bsr.VALID_CONFIG_IDS == VALID_CONFIG_IDS
    assert len(VALID_CONFIG_IDS) == 8


@pytest.mark.parametrize("config_id", PROFILE_LISTING_ORDER)
def test_catalog_abi_properties_match_the_identifier(config_id: str) -> None:
    info = ConfigValidator.VALID_CONFIGS[config_id]
    generated = config_id_to_env_json(config_id)
    assert generated["hardware_model"] == info["hardware_model"]
    assert generated["time_t_size_bits"] == info["time_t_size_bits"]
    assert generated["time_t_signed"] == info["time_t_signed"]
    model, signedness, width = config_id.split("_")
    assert generated["hardware_model"] == model.upper()
    assert generated["time_t_signed"] == signedness
    assert generated["time_t_size_bits"] == int(width.removesuffix("bit"))


@pytest.mark.parametrize("config_id", PROFILE_LISTING_ORDER)
def test_generated_profiles_pass_issue_75_and_keep_unknown_capabilities(
    config_id: str,
) -> None:
    generated = config_id_to_env_json(config_id)
    effective = prepare_environment_config(generated)
    validated = validated_profile_config(config_id)
    assert effective == validated
    assert effective["config_id"] == config_id
    assert effective["time64_functions_available"] is None
    assert effective["d_time_bits_supported"] is None
    assert effective["d_time_bits_setting"] == "unknown"
    assert effective["c_library"] == "other"
    assert effective["c_library_other_text"] == "unspecified (derived from config id)"
    assert effective["os_or_rtos"] == "unspecified"
    if effective["time_t_size_bits"] == 32:
        assert effective["mitigation_path"] == "upgrade_env"
    else:
        assert effective["mitigation_path"] is None


@pytest.mark.parametrize("config_id", PROFILE_LISTING_ORDER)
def test_shared_converter_preserves_existing_batch_fields(config_id: str) -> None:
    generated = config_id_to_env_json(config_id)
    assert generated == bsr._config_id_to_env_json(config_id)
    assert set(generated) == {
        "config_id",
        "hardware_model",
        "time_t_size_bits",
        "time_t_signed",
        "time64_functions_available",
        "d_time_bits_supported",
        "d_time_bits_setting",
        "c_library",
        "c_library_other_text",
        "os_or_rtos",
        "notes",
        "scenario_hint",
        "mitigation_path",
    }
    assert generated["config_id"] == config_id
    assert "Derived from config id" in generated["notes"]


def test_unknown_profile_id_is_rejected_without_listing_aliases() -> None:
    with pytest.raises(UnknownConfigIdError, match="tacs configs"):
        validated_profile_config("not_a_profile")
    with pytest.raises(UnknownConfigIdError, match="tacs configs") as exc:
        validated_profile_config("ILP32_SIGNED_32BIT")
    assert "ILP32_SIGNED_32BIT" not in str(exc.value)


def test_generated_profile_documents_are_not_shared_mutable_state() -> None:
    first = config_id_to_env_json("ilp32_signed_32bit")
    first["notes"] = "mutated"
    first["time_t_size_bits"] = 64
    second = config_id_to_env_json("ilp32_signed_32bit")
    assert second["notes"] != "mutated"
    assert second["time_t_size_bits"] == 32
    catalog_before = dict(ConfigValidator.VALID_CONFIGS["ilp32_signed_32bit"])
    validated_profile_config("ilp32_signed_32bit")["notes"] = "mutated"
    assert ConfigValidator.VALID_CONFIGS["ilp32_signed_32bit"] == catalog_before


# --- Local scan CLI ---------------------------------------------------------


@pytest.mark.parametrize("config_id", PROFILE_LISTING_ORDER)
def test_scan_accepts_every_supported_config_id(tmp_path: Path, config_id: str) -> None:
    result, out = _scan(tmp_path, "--config-id", config_id)
    assert result.exit_code == 0, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    env = report["meta"]["environment_config"]
    expected = validated_profile_config(config_id)
    assert env["config_id"] == config_id
    assert env["hardware_model"] == expected["hardware_model"]
    assert env["time_t_size_bits"] == expected["time_t_size_bits"]
    assert env["time_t_signed"] == expected["time_t_signed"]
    assert env["time64_functions_available"] is None
    assert env["scenario_hint"] == expected["scenario_hint"]
    assert env["mitigation_path"] == expected["mitigation_path"]


@pytest.mark.parametrize("config_id", ["not_a_profile", "ILP32_SIGNED_32BIT", "ilp32"])
def test_scan_rejects_unknown_and_noncanonical_ids(
    tmp_path: Path, config_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    constructed = {"count": 0}

    def boom(*_args, **_kwargs):
        constructed["count"] += 1
        raise AssertionError("scan pipeline must not start")

    monkeypatch.setattr("tacs.scan_command.ScanningPipeline", boom)
    result, out = _scan(tmp_path, "--config-id", config_id)
    assert result.exit_code == 1
    assert not out.exists()
    assert "tacs configs" in (result.output + (result.stderr or ""))
    assert constructed["count"] == 0


def test_scan_rejects_config_id_with_env_config(tmp_path: Path) -> None:
    env = tmp_path / "env.json"
    env.write_text(json.dumps(config_id_to_env_json("ilp32_signed_32bit")), encoding="utf-8")
    result, out = _scan(
        tmp_path,
        "--config-id",
        "ilp32_signed_32bit",
        "--env-config",
        str(env),
    )
    assert result.exit_code == 1
    assert not out.exists()
    assert "mutually exclusive" in (result.output + (result.stderr or ""))


def test_scan_preserves_custom_json_and_omission(tmp_path: Path) -> None:
    env = tmp_path / "env.json"
    env.write_text(json.dumps(config_id_to_env_json("lp64_signed_64bit")), encoding="utf-8")
    custom, custom_out = _scan(tmp_path, "--env-config", str(env), out_name="custom.json")
    assert custom.exit_code == 0, custom.output
    custom_report = json.loads(custom_out.read_text(encoding="utf-8"))
    assert custom_report["meta"]["environment_config"]["config_id"] == "lp64_signed_64bit"

    omitted, omitted_out = _scan(tmp_path, out_name="omitted.json")
    assert omitted.exit_code == 0, omitted.output
    omitted_report = json.loads(omitted_out.read_text(encoding="utf-8"))
    assert omitted_report["meta"]["environment_config"] is None


def test_scan_still_rejects_invalid_custom_json(tmp_path: Path) -> None:
    env = tmp_path / "bad.json"
    env.write_text(json.dumps({"hardware_model": "ILP32"}), encoding="utf-8")
    result, out = _scan(tmp_path, "--env-config", str(env))
    assert result.exit_code == 1
    assert not out.exists()


def test_unknown_config_id_fails_before_provider_construction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    constructed = {"count": 0}

    def boom(*_args, **_kwargs):
        constructed["count"] += 1
        raise AssertionError("provider client must not be constructed")

    monkeypatch.setattr("tacs.core.pipeline.create_llm_client", boom)
    monkeypatch.setattr("tacs.core.function_llm_client.FunctionLLMClient", boom)
    result, out = _scan(
        tmp_path,
        "--config-id",
        "not_a_profile",
        "--llm",
        "openai",
        "--model",
        "gpt-test",
    )
    assert result.exit_code == 1
    assert not out.exists()
    assert constructed["count"] == 0


# --- Batch scan CLI ---------------------------------------------------------


@pytest.mark.parametrize("config_id", PROFILE_LISTING_ORDER)
def test_batch_accepts_every_invocation_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config_id: str
) -> None:
    sample = _source_tree(tmp_path)
    _stub_repo(monkeypatch, sample)

    def detect_forbidden(*_args, **_kwargs):
        raise AssertionError("detection must be skipped when --config-id is set")

    monkeypatch.setattr(
        "config_detector.likelihoods.detect_config_likelihoods", detect_forbidden
    )
    code = _batch(tmp_path, _write_repos(tmp_path), "--config-id", config_id)
    assert code == 0
    findings = next((tmp_path / "batch_out").glob("*/repos/*/findings.json"))
    env = json.loads(findings.read_text(encoding="utf-8"))["meta"]["environment_config"]
    assert env == validated_profile_config(config_id)
    detection = json.loads(
        next((tmp_path / "batch_out").glob("*/repos/*/config_detection.json")).read_text(
            encoding="utf-8"
        )
    )
    assert detection["skipped"] is True
    assert detection["config_id"] == config_id


def test_batch_matching_override_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = _source_tree(tmp_path)
    _stub_repo(monkeypatch, sample)
    code = _batch(
        tmp_path,
        _write_repos(tmp_path, "ilp32_signed_64bit"),
        "--config-id",
        "ilp32_signed_64bit",
    )
    assert code == 0
    meta = json.loads(
        next((tmp_path / "batch_out").glob("*/repos/*/meta.json")).read_text(encoding="utf-8")
    )
    assert meta["effective_config_id"] == "ilp32_signed_64bit"
    assert meta["config_source"] == "explicit"


def test_batch_conflicting_override_is_rejected_before_preparation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepared = {"count": 0}

    def boom(*_args, **_kwargs):
        prepared["count"] += 1
        raise AssertionError("repository preparation must not start")

    monkeypatch.setattr(bsr, "_prepare_repo", boom)
    with pytest.raises(SystemExit, match="conflicts with --config-id"):
        _batch(
            tmp_path,
            _write_repos(tmp_path, "lp64_signed_64bit"),
            "--config-id",
            "ilp32_signed_32bit",
        )
    assert prepared["count"] == 0


def test_batch_invalid_override_is_rejected_when_profile_is_selected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        bsr,
        "_prepare_repo",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("repository preparation must not start")
        ),
    )
    with pytest.raises(SystemExit, match="invalid config_override"):
        _batch(
            tmp_path,
            _write_repos(tmp_path, "not_a_profile"),
            "--config-id",
            "ilp32_signed_32bit",
        )


def test_batch_rejects_invalid_invocation_profile(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="tacs configs"):
        _batch(tmp_path, _write_repos(tmp_path), "--config-id", "ILP32_SIGNED_32BIT")


def test_batch_matching_explicit_fallback_is_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = _source_tree(tmp_path)
    _stub_repo(monkeypatch, sample)
    code = _batch(
        tmp_path,
        _write_repos(tmp_path),
        "--config-id",
        "lp64_signed_64bit",
        "--fallback-config",
        "lp64_signed_64bit",
    )
    assert code == 0


def test_batch_conflicting_explicit_fallback_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="conflicts with --config-id"):
        _batch(
            tmp_path,
            _write_repos(tmp_path),
            "--config-id",
            "lp64_signed_64bit",
            "--fallback-config",
            "ilp32_signed_32bit",
        )


def test_batch_invalid_explicit_fallback_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="invalid --fallback-config"):
        _batch(
            tmp_path,
            _write_repos(tmp_path),
            "--config-id",
            "lp64_signed_64bit",
            "--fallback-config",
            "not_a_profile",
        )


def test_batch_implicit_fallback_does_not_conflict_with_config_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = _source_tree(tmp_path)
    _stub_repo(monkeypatch, sample)
    code = _batch(
        tmp_path,
        _write_repos(tmp_path),
        "--config-id",
        "lp64_signed_64bit",
    )
    assert code == 0
    meta = json.loads(
        next((tmp_path / "batch_out").glob("*/repos/*/meta.json")).read_text(encoding="utf-8")
    )
    assert meta["effective_config_id"] == "lp64_signed_64bit"


def test_batch_without_config_id_keeps_override_behavior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = _source_tree(tmp_path)
    _stub_repo(monkeypatch, sample)
    code = _batch(
        tmp_path,
        _write_repos(tmp_path, "ilp32_unsigned_32bit"),
    )
    assert code == 0
    meta = json.loads(
        next((tmp_path / "batch_out").glob("*/repos/*/meta.json")).read_text(encoding="utf-8")
    )
    assert meta["effective_config_id"] == "ilp32_unsigned_32bit"
    assert meta["config_source"] == "explicit"


# --- Profile listing --------------------------------------------------------


def test_configs_command_lists_every_profile_once_in_stable_order() -> None:
    result = CliRunner().invoke(app, ["configs"])
    assert result.exit_code == 0, result.output
    text = result.output
    assert text == format_profile_listing()
    positions = [text.index(config_id) for config_id in PROFILE_LISTING_ORDER]
    assert positions == sorted(positions)
    for config_id in PROFILE_LISTING_ORDER:
        assert text.count(config_id) == 1
        info = ConfigValidator.VALID_CONFIGS[config_id]
        assert info["hardware_model"] in text
        assert info["time_t_signed"] in text
        assert info["description"] in text
    assert "unknown" in text.lower()
    assert "analysis assumptions" in text
    assert "verified" in text


def test_configs_command_needs_no_sources_provider_or_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(*_args, **_kwargs):
        raise AssertionError("tacs configs must not start a scan or provider")

    monkeypatch.setattr("tacs.scan_command.ScanningPipeline", boom)
    monkeypatch.setattr("tacs.core.pipeline.create_llm_client", boom)
    result = CliRunner().invoke(app, ["configs"])
    assert result.exit_code == 0, result.output


# --- Local and batch equivalence -------------------------------------------


@pytest.mark.parametrize("config_id", PROFILE_LISTING_ORDER)
def test_local_and_batch_profile_selection_share_the_effective_config(
    config_id: str,
) -> None:
    local = validated_profile_config(config_id)
    batch = prepare_environment_config(bsr._config_id_to_env_json(config_id))
    custom = prepare_environment_config(config_id_to_env_json(config_id))
    assert local == batch == custom


def test_config_id_and_equivalent_json_produce_the_same_analysis(tmp_path: Path) -> None:
    root = _source_tree(tmp_path)
    generated = config_id_to_env_json("ilp32_signed_32bit")
    env = tmp_path / "generated.json"
    env.write_text(json.dumps(generated), encoding="utf-8")

    profile, profile_out = _scan(
        tmp_path, "--config-id", "ilp32_signed_32bit", out_name="profile.json"
    )
    custom, custom_out = _scan(
        tmp_path, "--env-config", str(env), out_name="custom.json"
    )
    assert profile.exit_code == 0, profile.output
    assert custom.exit_code == 0, custom.output
    left = json.loads(profile_out.read_text(encoding="utf-8"))
    right = json.loads(custom_out.read_text(encoding="utf-8"))
    assert left["candidates"] == right["candidates"]
    assert left["findings"] == right["findings"]
    assert left["meta"]["environment_config"] == right["meta"]["environment_config"]
    assert left["meta"]["analysis_status"] == right["meta"]["analysis_status"]
    assert root.exists()


# --- Corrective review coverage --------------------------------------------


def _combined_output(result) -> str:
    return (result.output or "") + (getattr(result, "stderr", None) or "")


def _forbid_pipeline(monkeypatch: pytest.MonkeyPatch) -> dict[str, int]:
    constructed = {"pipeline": 0, "provider": 0}

    def boom_pipeline(*_args, **_kwargs):
        constructed["pipeline"] += 1
        raise AssertionError("scan pipeline must not start")

    def boom_provider(*_args, **_kwargs):
        constructed["provider"] += 1
        raise AssertionError("provider client must not be constructed")

    monkeypatch.setattr("tacs.scan_command.ScanningPipeline", boom_pipeline)
    monkeypatch.setattr("tacs.core.pipeline.create_llm_client", boom_provider)
    return constructed


@pytest.mark.parametrize(
    "extra",
    [
        ("--config-id", ""),
        ("--config-id", "   "),
        ("--config-id", "not_a_profile"),
        ("--config-id", "ILP32_SIGNED_32BIT"),
    ],
)
def test_scan_rejects_explicit_invalid_profile_before_analysis(
    tmp_path: Path, extra: tuple[str, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    constructed = _forbid_pipeline(monkeypatch)
    result, out = _scan(tmp_path, *extra, "--llm", "openai", "--model", "gpt-test")
    text = _combined_output(result)
    assert result.exit_code == 1
    assert not out.exists()
    assert "tacs configs" in text
    assert constructed == {"pipeline": 0, "provider": 0}
    supplied = extra[1]
    if supplied.strip() and supplied not in VALID_CONFIG_IDS:
        assert supplied not in text


def test_scan_omitted_config_id_still_records_no_environment(tmp_path: Path) -> None:
    result, out = _scan(tmp_path)
    assert result.exit_code == 0, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["meta"]["environment_config"] is None


def test_scan_accepts_a_valid_exact_profile(tmp_path: Path) -> None:
    result, out = _scan(tmp_path, "--config-id", "ilp32_signed_32bit")
    assert result.exit_code == 0, result.output
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["meta"]["environment_config"]["config_id"] == "ilp32_signed_32bit"


def test_empty_config_id_and_valid_env_config_are_mutually_exclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env = tmp_path / "env.json"
    env.write_text(json.dumps(config_id_to_env_json("ilp32_signed_32bit")), encoding="utf-8")
    constructed = _forbid_pipeline(monkeypatch)
    result, out = _scan(tmp_path, "--config-id", "", "--env-config", str(env))
    assert result.exit_code == 1
    assert not out.exists()
    assert "mutually exclusive" in _combined_output(result)
    assert constructed["pipeline"] == 0


def test_valid_config_id_and_empty_env_config_are_mutually_exclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    constructed = _forbid_pipeline(monkeypatch)
    result, out = _scan(
        tmp_path, "--config-id", "ilp32_signed_32bit", "--env-config", ""
    )
    assert result.exit_code == 1
    assert not out.exists()
    assert "mutually exclusive" in _combined_output(result)
    assert constructed["pipeline"] == 0


def test_explicitly_empty_env_config_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    constructed = _forbid_pipeline(monkeypatch)
    result, out = _scan(tmp_path, "--env-config", "")
    assert result.exit_code == 1
    assert not out.exists()
    assert "empty" in _combined_output(result)
    assert constructed["pipeline"] == 0


def test_batch_rejects_empty_invocation_profile(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="empty --config-id"):
        _batch(tmp_path, _write_repos(tmp_path), "--config-id", "")


def _write_repo_records(tmp_path: Path, records: list[dict]) -> Path:
    path = tmp_path / "repos.jsonl"
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize(
    "override",
    [None, "", "   ", 32, "not_a_profile"],
)
def test_batch_rejects_malformed_explicit_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, override: object
) -> None:
    monkeypatch.setattr(
        bsr,
        "_prepare_repo",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("repository preparation must not start")
        ),
    )
    repos = _write_repo_records(
        tmp_path,
        [
            {
                "repo_url": "https://example.com/local/sample.git",
                "scan_overrides": {"config_override": override},
            }
        ],
    )
    with pytest.raises(SystemExit, match="invalid config_override"):
        _batch(tmp_path, repos, "--config-id", "ilp32_signed_32bit")


def test_batch_absent_override_is_permitted_with_invocation_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = _source_tree(tmp_path)
    _stub_repo(monkeypatch, sample)
    code = _batch(
        tmp_path,
        _write_repo_records(
            tmp_path, [{"repo_url": "https://example.com/local/sample.git"}]
        ),
        "--config-id",
        "ilp32_signed_32bit",
    )
    assert code == 0


def test_batch_accepts_historically_normalized_matching_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = _source_tree(tmp_path)
    _stub_repo(monkeypatch, sample)
    code = _batch(
        tmp_path,
        _write_repos(tmp_path, " ILP32_SIGNED_32BIT "),
        "--config-id",
        "ilp32_signed_32bit",
    )
    assert code == 0


def test_batch_later_conflicting_override_prepares_neither_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepared: list[str] = []

    def boom(identity, repo_url: str) -> None:
        prepared.append(repo_url)
        raise AssertionError("repository preparation must not start")

    monkeypatch.setattr(bsr, "_prepare_repo", boom)
    repos = _write_repo_records(
        tmp_path,
        [
            {
                "repo_url": "https://example.com/local/first.git",
                "scan_overrides": {"config_override": "ilp32_signed_32bit"},
            },
            {
                "repo_url": "https://example.com/local/second.git",
                "scan_overrides": {"config_override": "lp64_signed_64bit"},
            },
        ],
    )
    with pytest.raises(SystemExit, match="conflicts with --config-id") as exc:
        _batch(tmp_path, repos, "--config-id", "ilp32_signed_32bit")
    assert "manifest line 2" in str(exc.value)
    assert "example.com/local/second.git" not in str(exc.value)
    assert prepared == []
    assert not (tmp_path / "batch_out").exists() or not any(
        (tmp_path / "batch_out").glob("*/repos/*/findings.json")
    )


def test_batch_override_preflight_respects_filters_enabled_and_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = _source_tree(tmp_path)
    _stub_repo(monkeypatch, sample)
    records = [
        {
            "repo_url": "https://example.com/local/keep.git",
            "name": "keep",
            "scan_overrides": {"config_override": "ilp32_signed_32bit"},
        },
        {
            "repo_url": "https://example.com/local/disabled.git",
            "name": "disabled",
            "enabled": False,
            "scan_overrides": {"config_override": "lp64_signed_64bit"},
        },
        {
            "repo_url": "https://example.com/local/filtered.git",
            "name": "filtered",
            "scan_overrides": {"config_override": "lp64_signed_64bit"},
        },
        {
            "repo_url": "https://example.com/local/limited.git",
            "name": "limited",
            "scan_overrides": {"config_override": "lp64_signed_64bit"},
        },
    ]
    code = _batch(
        tmp_path,
        _write_repo_records(tmp_path, records),
        "--config-id",
        "ilp32_signed_32bit",
        "--repo",
        "keep",
        "--limit",
        "1",
    )
    assert code == 0
    findings = [
        path
        for path in (tmp_path / "batch_out").glob("*/repos/*/findings.json")
        if path.parts[-4] != "latest"
    ]
    assert len(findings) == 1


def test_batch_omitted_config_id_keeps_historical_empty_override_behavior(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sample = _source_tree(tmp_path)
    _stub_repo(monkeypatch, sample)
    code = _batch(
        tmp_path,
        _write_repo_records(
            tmp_path,
            [
                {
                    "repo_url": "https://example.com/local/sample.git",
                    "scan_overrides": {"config_override": ""},
                }
            ],
        ),
    )
    assert code == 0


def test_unknown_profile_diagnostics_do_not_echo_canaries() -> None:
    long_id = "x" * 400
    canary = "ghp_EXAMPLECANARYTOKENVALUE1234567890"
    for value in (long_id, canary):
        with pytest.raises(UnknownConfigIdError) as exc:
            validated_profile_config(value)
        message = str(exc.value)
        assert value not in message
        assert "tacs configs" in message
        assert "ilp32_signed_32bit" in message


def test_batch_invalid_override_diagnostic_does_not_echo_canary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        bsr,
        "_prepare_repo",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("repository preparation must not start")
        ),
    )
    canary = "ghp_EXAMPLECANARYTOKENVALUE1234567890"
    repos = _write_repos(tmp_path, canary)
    with pytest.raises(SystemExit) as exc:
        _batch(tmp_path, repos, "--config-id", "ilp32_signed_32bit")
    message = str(exc.value)
    assert canary not in message
    assert "invalid config_override" in message
    assert "manifest line 1" in message
    assert "example.com/local/sample.git" not in message


def test_batch_preflight_rejects_generated_profile_that_fails_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prepared = {"count": 0}

    def boom(*_args, **_kwargs):
        prepared["count"] += 1
        raise AssertionError("repository preparation must not start")

    def invalid_generated(config_id: str) -> dict:
        document = config_id_to_env_json(config_id)
        document["mitigation_path"] = None
        return document

    monkeypatch.setattr(bsr, "_prepare_repo", boom)
    monkeypatch.setattr(
        "tacs.core.env_profiles.config_id_to_env_json", invalid_generated
    )
    monkeypatch.setattr(
        "tacs.core.pipeline.create_llm_client",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("provider client must not be constructed")
        ),
    )
    with pytest.raises(SystemExit, match="failed environment validation"):
        _batch(
            tmp_path,
            _write_repos(tmp_path),
            "--config-id",
            "ilp32_signed_32bit",
            "--llm",
            "openai",
        )
    assert prepared["count"] == 0


def test_pipeline_constructor_keeps_baseline_positional_bindings() -> None:
    import inspect

    from tacs.core.pipeline import ScanningPipeline

    parameters = list(inspect.signature(ScanningPipeline.__init__).parameters)
    assert parameters[-1] == "environment_config"
    assert (
        inspect.signature(ScanningPipeline.__init__)
        .parameters["environment_config"]
        .kind
        is inspect.Parameter.KEYWORD_ONLY
    )
    baseline_after_path = [
        "debug_pass2",
        "debug_candidates",
        "debug_pass2_detailed",
        "debug_llm_raw",
        "debug_pass2_prompt",
    ]
    path_index = parameters.index("environment_config_path")
    assert parameters[path_index + 1 : path_index + 6] == baseline_after_path


def test_pipeline_positional_constructor_still_loads_custom_json(tmp_path: Path) -> None:
    from tacs.core.pipeline import ScanningPipeline

    env = tmp_path / "env.json"
    env.write_text(json.dumps(config_id_to_env_json("lp64_signed_64bit")), encoding="utf-8")
    pipeline = ScanningPipeline(
        str(SCANNER),
        "none",
        "none",
        0.85,
        100,
        300,
        True,
        5,
        64,
        64,
        False,
        True,
        False,
        40,
        20,
        250000,
        str(env),
        True,
    )
    assert pipeline.debug_pass2 is True
    assert pipeline.environment_config["config_id"] == "lp64_signed_64bit"


def test_pipeline_in_memory_profile_uses_issue_75_validation() -> None:
    from tacs.core.pipeline import EnvironmentConfigError, ScanningPipeline

    pipeline = ScanningPipeline(
        str(SCANNER),
        llm_type="none",
        model="none",
        environment_config=validated_profile_config("ilp32_unsigned_64bit"),
    )
    assert pipeline.environment_config["config_id"] == "ilp32_unsigned_64bit"
    assert pipeline.environment_config["time_t_size_bits"] == 64

    with pytest.raises(EnvironmentConfigError):
        ScanningPipeline(
            str(SCANNER),
            llm_type="none",
            model="none",
            environment_config={},
        )
    with pytest.raises(EnvironmentConfigError):
        ScanningPipeline(
            str(SCANNER),
            llm_type="none",
            model="none",
            environment_config=[],
        )


def test_pipeline_rejects_file_and_in_memory_config_together(tmp_path: Path) -> None:
    from tacs.core.pipeline import EnvironmentConfigError, ScanningPipeline

    env = tmp_path / "env.json"
    env.write_text(json.dumps(config_id_to_env_json("ilp32_signed_32bit")), encoding="utf-8")
    with pytest.raises(EnvironmentConfigError, match="both"):
        ScanningPipeline(
            str(SCANNER),
            llm_type="none",
            model="none",
            environment_config_path=str(env),
            environment_config=validated_profile_config("ilp32_signed_32bit"),
        )


def test_listing_order_is_derived_from_catalog_properties() -> None:
    expected = tuple(
        sorted(
            ConfigValidator.VALID_CONFIGS,
            key=lambda config_id: (
                {"ILP32": 0, "LP64": 1}[
                    ConfigValidator.VALID_CONFIGS[config_id]["hardware_model"]
                ],
                {"signed": 0, "unsigned": 1}[
                    ConfigValidator.VALID_CONFIGS[config_id]["time_t_signed"]
                ],
                ConfigValidator.VALID_CONFIGS[config_id]["time_t_size_bits"],
            ),
        )
    )
    assert supported_config_ids() == expected
    assert config_id_to_env_json(" ILP32_SIGNED_64BIT ")["config_id"] == "ilp32_signed_64bit"


@pytest.mark.parametrize(
    "config_id",
    [
        "ghp_EXAMPLECANARYTOKENVALUE1234567890",
        "x" * 400,
    ],
)
def test_invalid_in_memory_config_does_not_echo_supplied_config_id(
    config_id: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tacs.core.pipeline import EnvironmentConfigError, ScanningPipeline

    constructed = {"provider": 0, "analysis": 0}

    def boom_provider(*_args, **_kwargs):
        constructed["provider"] += 1
        raise AssertionError("provider client must not be constructed")

    def boom_analysis(*_args, **_kwargs):
        constructed["analysis"] += 1
        raise AssertionError("analysis must not start")

    monkeypatch.setattr("tacs.core.pipeline.create_llm_client", boom_provider)
    monkeypatch.setattr("tacs.core.pipeline.DiscoveryManager", boom_analysis)

    invalid = config_id_to_env_json("ilp32_signed_32bit")
    invalid["config_id"] = config_id
    invalid["mitigation_path"] = None

    with pytest.raises(EnvironmentConfigError) as exc:
        ScanningPipeline(
            str(SCANNER),
            llm_type="openai",
            model="gpt-test",
            environment_config=invalid,
        )
    message = str(exc.value)
    assert "Environment config in-memory configuration is invalid:" in message
    assert config_id not in message
    assert constructed == {"provider": 0, "analysis": 0}
