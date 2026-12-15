# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Atomic publication of validated SARIF documents.

Filesystem protection model (limits):
- Rejects destination symbolic links via ``lstat`` before replacement.
- Rejects destinations that refer to the same underlying file as the canonical
  input using resolved-path equality and ``os.path.samefile`` when both paths
  exist as filesystem objects.
- Rejects hard-linked aliases of the input when ``samefile`` reports identity.
- Ordinary failures leave the original input bytes and existing destination
  bytes unchanged and attempt temporary-file cleanup.
- Concurrent filesystem changes (TOCTOU races) are not fully prevented; this
  is not a claim of protection against all hostile race conditions. When an
  unexpected filesystem error prevents a required identity check, export fails
  closed rather than proceeding.
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from typing import Any

from report_renderer.sarif.convert import convert_scan_results_to_sarif
from report_renderer.sarif.errors import SarifExportError
from report_renderer.sarif.validate import encode_sarif_document, validate_encoded_sarif
from tacs.core.schema import ScanResults

_ENCODING = "utf-8"
_TEMPORARY_SUFFIX = ".tmp"


def _temporary_prefix(destination: Path) -> str:
    return f".{destination.name}."


def _existing_mode(destination: Path) -> int | None:
    try:
        st = os.lstat(destination)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SarifExportError(
            f"destination_inspect:{type(exc).__name__}"
        ) from None
    if stat.S_ISLNK(st.st_mode):
        raise SarifExportError("destination_is_symlink")
    if stat.S_ISDIR(st.st_mode):
        raise SarifExportError("destination_is_directory")
    if not stat.S_ISREG(st.st_mode):
        raise SarifExportError("destination_not_regular_file")
    if not os.access(destination, os.W_OK):
        raise SarifExportError("destination_not_writable")
    return stat.S_IMODE(st.st_mode)


def _paths_alias_same_file(left: Path, right: Path) -> bool:
    """Return True when both paths name the same underlying file.

    Uses string/normpath equality, resolved-path equality, and ``samefile``
    when both exist. Unexpected OS errors fail closed.
    """
    left_s = os.path.normpath(str(left))
    right_s = os.path.normpath(str(right))
    if left_s == right_s:
        return True
    try:
        if left.expanduser().resolve() == right.expanduser().resolve():
            return True
    except OSError as exc:
        raise SarifExportError(
            f"path_identity_resolve:{type(exc).__name__}"
        ) from None
    try:
        left_exists = left.exists()
        right_exists = right.exists()
    except OSError as exc:
        raise SarifExportError(
            f"path_identity_exists:{type(exc).__name__}"
        ) from None
    if left_exists and right_exists:
        try:
            if os.path.samefile(left, right):
                return True
        except OSError as exc:
            raise SarifExportError(
                f"path_identity_samefile:{type(exc).__name__}"
            ) from None
    return False


def _reject_input_output_alias(
    destination: Path,
    input_path: os.PathLike[str] | str,
) -> None:
    source = Path(input_path)
    if _paths_alias_same_file(destination, source):
        raise SarifExportError("refusing_overwrite_canonical_input")


def _open_temporary(destination: Path) -> Any:
    return tempfile.NamedTemporaryFile(
        "w",
        encoding=_ENCODING,
        dir=destination.parent,
        prefix=_temporary_prefix(destination),
        suffix=_TEMPORARY_SUFFIX,
        delete=False,
    )


def render_sarif_text(
    results: ScanResults,
    *,
    path_prefix: str | None = None,
) -> str:
    """Convert and validate, returning the exact SARIF text to publish.

    Supplies the exact set of canonical candidate IDs so publication rejects
    substituted, omitted, or duplicated identities even when the result count
    matches.
    """
    expected_ids = {c.candidate_id for c in results.candidates}
    document = convert_scan_results_to_sarif(results, path_prefix=path_prefix)
    text = encode_sarif_document(document)
    validate_encoded_sarif(
        text,
        expected_result_count=len(results.candidates),
        expected_candidate_ids=expected_ids,
    )
    return text


def write_sarif_document(
    results: ScanResults,
    destination: os.PathLike[str] | str,
    *,
    path_prefix: str | None = None,
    input_path: os.PathLike[str] | str | None = None,
) -> Path:
    """Atomically publish a validated SARIF document.

    Encodes and validates before touching the destination. Writes a temporary
    file in the destination directory and replaces with ``os.replace``. Leaves
    an existing destination unchanged on failure and attempts temporary cleanup.
    Rejects symbolic links, directories, special files, and overwriting the
    canonical input path (including symlink and hard-link aliases).

    ``destination`` should preserve its final path component (do not
    ``resolve()`` through a destination symlink before calling this function)
    so that ``lstat`` can reject the link before replacement.
    """
    dest = Path(destination)
    if input_path is not None:
        _reject_input_output_alias(dest, input_path)

    text = render_sarif_text(results, path_prefix=path_prefix)
    mode = _existing_mode(dest)

    try:
        handle = _open_temporary(dest)
    except FileNotFoundError:
        raise SarifExportError("destination_directory_missing") from None
    except Exception as exc:  # noqa: BLE001
        raise SarifExportError(
            f"temporary_create:{type(exc).__name__}"
        ) from None

    tmp_name = handle.name
    published = False
    stage = "write"
    try:
        try:
            with handle:
                handle.write(text)
            if mode is not None:
                stage = "chmod"
                os.chmod(tmp_name, mode)
            else:
                try:
                    os.chmod(tmp_name, 0o600)
                except OSError:
                    pass
            stage = "replace"
            os.replace(tmp_name, dest)
            published = True
        except SarifExportError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise SarifExportError(
                f"publish_{stage}:{type(exc).__name__}"
            ) from None
    finally:
        if not published:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return dest
