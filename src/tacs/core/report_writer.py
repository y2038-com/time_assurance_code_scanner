# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Build, validate, and publish the canonical public result document.

The canonical report is either complete or not published. Every intended
candidate, assessment, and finding must convert to a row; counts and in-report
identity sequences are checked against the ``ScanResults`` collections; the
encoded text must validate as ``ScanResults``; and only then is the
destination replaced, atomically, from a temporary file in the same directory.

Error messages name the collection, index, stage, and exception class only.
They never carry record values, identifiers, source text, dictionary keys, or
pydantic input dumps, and the original exception is not chained into displayed
tracebacks.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, NoReturn, get_args

from pydantic import ValidationError
from pydantic_core.core_schema import ErrorType

from tacs.core.candidate_evidence import summarize_serialized_candidates
from tacs.core.model_assessment import (
    canonical_assessment_to_public_dict,
    summarize_serialized_assessments,
)
from tacs.core.schema import (
    CandidateEvidence,
    Finding,
    ModelAssessment,
    ScanMetadata,
    ScanResults,
)

_TEMPORARY_SUFFIX = ".tmp"
_ENCODING = "utf-8"

# Validation-error locations are reported only through these names, so a
# user-derived dictionary key can never reach a diagnostic.
_COLLECTIONS = ("candidates", "assessments", "findings")
_TOP_LEVEL_FIELDS = frozenset(ScanResults.model_fields)
_SECTION_FIELDS: dict[str, frozenset[str]] = {
    "meta": frozenset(ScanMetadata.model_fields),
    "candidates": frozenset(CandidateEvidence.model_fields),
    "assessments": frozenset(ModelAssessment.model_fields),
    "findings": frozenset(Finding.model_fields),
}
_PYDANTIC_ERROR_TYPES = frozenset(get_args(ErrorType))


class ReportSerializationError(RuntimeError):
    """The canonical report could not be built, encoded, or validated."""


class ReportPublicationError(ReportSerializationError):
    """A complete, valid report could not be written to its destination."""


def _fail(message: str) -> NoReturn:
    raise ReportSerializationError(
        f"canonical report serialization failed: {message}"
    ) from None


def _fail_publication(message: str) -> NoReturn:
    raise ReportPublicationError(
        f"canonical report publication failed: {message}"
    ) from None


def _snapshot(results: ScanResults, collection: str) -> list[Any]:
    value = getattr(results, collection, None)
    if not isinstance(value, list):
        _fail(f"{collection} collection is missing or not a list")
    return list(value)


def _expected_ids(
    records: Sequence[Any], collection: str, model: type, id_field: str | None
) -> list[str]:
    ids: list[str] = []
    for index, record in enumerate(records):
        if not isinstance(record, model):
            _fail(f"{collection}[{index}] (unexpected record type)")
        if id_field is None:
            continue
        try:
            value = getattr(record, id_field)
        except AttributeError:
            _fail(f"{collection}[{index}] ({id_field} is missing)")
        if not isinstance(value, str):
            _fail(f"{collection}[{index}] ({id_field} is not a string)")
        ids.append(value)
    return ids


def _dump(model: Any) -> dict[str, Any]:
    # A serializer warning means a field holds a value of the wrong type; it
    # becomes an exception whose text quotes the value, so it is never shown.
    return model.model_dump(warnings="error")


def _convert(
    records: Sequence[Any], collection: str, convert: Callable[[Any], dict[str, Any]]
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        try:
            row = convert(record)
        except Exception as exc:  # noqa: BLE001 - any failure aborts publication
            _fail(f"{collection}[{index}] ({type(exc).__name__})")
        if not isinstance(row, dict):
            _fail(f"{collection}[{index}] (row is not an object)")
        rows.append(row)
    return rows


def _convert_part(label: str, model: Any) -> dict[str, Any]:
    try:
        row = _dump(model)
    except Exception as exc:  # noqa: BLE001 - any failure aborts publication
        _fail(f"{label} ({type(exc).__name__})")
    if not isinstance(row, dict):
        _fail(f"{label} (row is not an object)")
    return row


def _finding_row(finding: Finding) -> dict[str, Any]:
    row = _dump(finding)
    fid = row.get("function_id")
    if fid is None or (isinstance(fid, str) and not fid.strip()):
        row["function_id"] = "unknown"
    elif not isinstance(fid, str):
        row["function_id"] = str(fid)
    return row


def _check_ids(
    rows: Sequence[dict[str, Any]], expected: Sequence[str], collection: str, id_field: str
) -> None:
    for index, (row, want) in enumerate(zip(rows, expected)):
        if row.get(id_field) != want:
            _fail(f"{collection}[{index}] ({id_field} does not match the intended record)")


def _check_count(collection: str, actual: Any, expected: int) -> None:
    if actual == expected:
        return
    if isinstance(actual, int) and not isinstance(actual, bool):
        _fail(f"{collection} has {actual} rows, expected {expected}")
    _fail(f"{collection} is not a count, expected {expected}")


def _summarize(
    label: str,
    summarize: Callable[..., Any],
    rows: list[dict[str, Any]],
    findings_count: int,
) -> Any:
    try:
        return summarize(rows, findings_count=findings_count)
    except Exception as exc:  # noqa: BLE001 - any failure aborts publication
        _fail(f"{label} reconciliation ({type(exc).__name__})")


def build_public_report(results: ScanResults) -> dict[str, Any]:
    """Return the canonical document as a dict, or raise ReportSerializationError.

    Legitimate upstream filtering, deduplication, and sanitization have already
    shaped the ``ScanResults`` collections; this function preserves them exactly
    (plus the long-standing finding ``function_id`` normalization) and recomputes
    the summaries from the rows it produced. Any other exception raised while
    building the document is reported as a controlled failure.
    """
    try:
        return _build_public_report(results)
    except ReportSerializationError:
        raise
    except Exception as exc:  # noqa: BLE001 - any failure aborts publication
        _fail(f"report construction ({type(exc).__name__})")


def _build_public_report(results: ScanResults) -> dict[str, Any]:
    if not isinstance(results, ScanResults):
        _fail("results (unexpected type)")
    meta_obj = getattr(results, "meta", None)
    if not isinstance(meta_obj, ScanMetadata):
        _fail("meta (unexpected type)")
    schema_version = getattr(results, "schema_version", None)
    if not isinstance(schema_version, str) or not schema_version.strip():
        _fail("schema_version is missing or invalid")

    candidates = _snapshot(results, "candidates")
    assessments = _snapshot(results, "assessments")
    findings = _snapshot(results, "findings")
    candidate_ids = _expected_ids(candidates, "candidates", CandidateEvidence, "candidate_id")
    assessment_ids = _expected_ids(assessments, "assessments", ModelAssessment, "assessment_id")
    _expected_ids(findings, "findings", Finding, None)

    cand_rows = _convert(candidates, "candidates", _dump)
    assessment_rows = _convert(assessments, "assessments", canonical_assessment_to_public_dict)
    finding_rows = _convert(findings, "findings", _finding_row)

    _check_count("candidates", len(cand_rows), len(candidate_ids))
    _check_count("assessments", len(assessment_rows), len(assessment_ids))
    _check_count("findings", len(finding_rows), len(findings))
    _check_ids(cand_rows, candidate_ids, "candidates", "candidate_id")
    _check_ids(assessment_rows, assessment_ids, "assessments", "assessment_id")

    meta = _convert_part("meta", meta_obj)

    candidate_summary = _summarize(
        "candidate_summary", summarize_serialized_candidates, cand_rows, len(finding_rows)
    )
    assessment_summary = _summarize(
        "assessment_summary", summarize_serialized_assessments, assessment_rows, len(finding_rows)
    )
    _check_count("candidate_summary.total", candidate_summary.total, len(candidates))
    _check_count("assessment_summary.total", assessment_summary.total, len(assessments))
    _check_count("candidate_summary.findings", candidate_summary.findings, len(findings))
    _check_count("assessment_summary.findings", assessment_summary.findings, len(findings))
    meta["candidate_summary"] = _convert_part("candidate_summary", candidate_summary)
    meta["assessment_summary"] = _convert_part("assessment_summary", assessment_summary)

    return {
        "schema_version": schema_version,
        "meta": meta,
        "candidates": cand_rows,
        "assessments": assessment_rows,
        "findings": finding_rows,
    }


def _describe_location(loc: Sequence[Any]) -> str:
    parts = list(loc)
    if not parts or not isinstance(parts[0], str) or parts[0] not in _TOP_LEVEL_FIELDS:
        return "<document>"
    section = parts.pop(0)
    described = section
    record_level = section == "meta"
    if section in _COLLECTIONS and parts and isinstance(parts[0], int):
        described += f"[{parts.pop(0)}]"
        record_level = True
    if record_level and parts and isinstance(parts[0], str) and parts[0] in _SECTION_FIELDS[section]:
        described += f".{parts.pop(0)}"
    if parts:
        described += ".<nested>"
    return described


def _describe_validation_error(exc: ValidationError) -> str:
    try:
        errors = exc.errors(include_url=False, include_context=False, include_input=False)
        first = errors[0] if errors else {}
        error_type = first.get("type")
        if error_type not in _PYDANTIC_ERROR_TYPES:
            error_type = "unknown"
        return (
            f"{len(errors)} error(s); first at "
            f"{_describe_location(first.get('loc', ()))} ({error_type})"
        )
    except Exception:  # noqa: BLE001 - the diagnostic must not fail the failure path
        return "details unavailable"


def serialize_public_report(results: ScanResults) -> str:
    """Return the validated canonical JSON text, or raise ReportSerializationError.

    The text is exactly what will be published; validation parses it but never
    re-serializes the validated model.
    """
    out = build_public_report(results)
    try:
        text = json.dumps(out, indent=2, allow_nan=False)
    except Exception as exc:  # noqa: BLE001 - any failure aborts publication
        _fail(f"encoding ({type(exc).__name__})")
    try:
        ScanResults.model_validate(json.loads(text))
    except ValidationError as exc:
        _fail(f"public schema validation, {_describe_validation_error(exc)}")
    except Exception as exc:  # noqa: BLE001 - any failure aborts publication
        _fail(f"public schema validation ({type(exc).__name__})")
    return text


def _temporary_prefix(destination: Path) -> str:
    return f".{destination.name}."


def temporary_report_paths(destination: os.PathLike[str] | str) -> list[Path]:
    """Temporary files ``write_public_report`` may leave if the process is killed."""
    dest = Path(destination)
    directory = dest.parent
    prefix = _temporary_prefix(dest)
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return [
        directory / name
        for name in names
        if name.startswith(prefix) and name.endswith(_TEMPORARY_SUFFIX)
    ]


def _existing_mode(destination: Path) -> int | None:
    """Permission bits of an existing regular-file destination, or None if absent.

    Writability is the executing process's effective access (``os.access``),
    not the permission bits alone; a privileged process may pass where the bits
    would deny an ordinary user.
    """
    try:
        st = os.lstat(destination)
    except FileNotFoundError:
        return None
    except OSError as exc:
        _fail_publication(f"inspecting destination ({type(exc).__name__})")
    if stat.S_ISLNK(st.st_mode):
        _fail_publication("destination is a symbolic link")
    if stat.S_ISDIR(st.st_mode):
        _fail_publication("destination is a directory")
    if not stat.S_ISREG(st.st_mode):
        _fail_publication("destination is not a regular file")
    if not os.access(destination, os.W_OK):
        _fail_publication("destination is not writable")
    return stat.S_IMODE(st.st_mode)


def _open_temporary(destination: Path) -> Any:
    # NamedTemporaryFile owns the descriptor from creation, closing it and
    # removing the file itself if opening the text stream fails.
    return tempfile.NamedTemporaryFile(
        "w",
        encoding=_ENCODING,
        dir=destination.parent,
        prefix=_temporary_prefix(destination),
        suffix=_TEMPORARY_SUFFIX,
        delete=False,
    )


def write_public_report(results: ScanResults, path: os.PathLike[str] | str) -> None:
    """Build, validate, and atomically publish the canonical report at ``path``.

    Nothing touches the destination until the complete document has been
    encoded and validated. The text is written to a temporary file in the
    destination directory, closed, and moved over the destination with
    ``os.replace``. A new destination keeps the temporary file's owner-only
    permissions; an existing regular file's permission bits are copied.
    Symbolic links, directories, special files, and destinations the process
    cannot write are rejected. On any handled failure the destination is
    unchanged and removal of the temporary file is attempted. Ownership, ACLs,
    and extended attributes of a replaced file are not preserved, and no fsync
    is performed.
    """
    text = serialize_public_report(results)
    destination = Path(path)
    mode = _existing_mode(destination)

    try:
        handle = _open_temporary(destination)
    except FileNotFoundError:
        _fail_publication("destination directory does not exist")
    except Exception as exc:  # noqa: BLE001 - any failure aborts publication
        _fail_publication(f"creating temporary file ({type(exc).__name__})")

    tmp_name = handle.name
    published = False
    stage = "writing temporary file"
    try:
        try:
            with handle:
                handle.write(text)
            if mode is not None:
                stage = "setting permissions"
                os.chmod(tmp_name, mode)
            stage = "replacing destination"
            os.replace(tmp_name, destination)
            published = True
        except Exception as exc:  # noqa: BLE001 - any failure aborts publication
            _fail_publication(f"{stage} ({type(exc).__name__})")
    finally:
        if not published:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
