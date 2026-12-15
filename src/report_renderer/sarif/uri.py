# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Scan-root-relative path normalization for SARIF artifact URIs."""

from __future__ import annotations

import re
from urllib.parse import quote, unquote

from report_renderer.sarif.errors import SarifExportError

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_UNC_RE = re.compile(r"^\\\\|^//[^/]")


def normalize_relative_path(path: str, *, field: str) -> str:
    """Normalize a relative path to POSIX form without resolving the filesystem.

    Accepts POSIX or Windows-style relative separators. Rejects absolute paths,
    URI schemes, UNC paths, empty paths, control characters, and ``..``
    segments (including after percent-decoding of each segment).
    """
    if not isinstance(path, str):
        raise SarifExportError(f"{field} must be a string")
    if path == "" or path.strip() == "":
        raise SarifExportError(f"{field} must be a non-empty relative path")
    if _CONTROL_RE.search(path):
        raise SarifExportError(f"{field} contains control characters")
    if path.startswith(("/", "\\")):
        raise SarifExportError(f"{field} must not be absolute")
    if _DRIVE_RE.match(path):
        raise SarifExportError(f"{field} must not be an absolute Windows path")
    if _UNC_RE.match(path):
        raise SarifExportError(f"{field} must not be a UNC path")
    if _URI_SCHEME_RE.match(path):
        raise SarifExportError(f"{field} must not include a URI scheme")

    posix = path.replace("\\", "/")
    while "//" in posix:
        posix = posix.replace("//", "/")
    posix = posix.strip("/")
    if not posix:
        raise SarifExportError(f"{field} must be a non-empty relative path")

    for segment in posix.split("/"):
        if segment in ("", "."):
            raise SarifExportError(f"{field} contains an empty or '.' path segment")
        if segment == "..":
            raise SarifExportError(f"{field} must not contain '..' segments")
        try:
            decoded = unquote(segment, errors="strict")
        except Exception as exc:
            raise SarifExportError(f"{field} has an undecodable path segment") from exc
        if decoded == ".." or "\\" in decoded or "/" in decoded:
            raise SarifExportError(
                f"{field} must not contain traversal or separator sequences "
                "after percent-decoding"
            )
        if _CONTROL_RE.search(decoded):
            raise SarifExportError(f"{field} contains control characters after decoding")
    return posix


def validate_path_prefix(path_prefix: str | None) -> None:
    """Validate ``--sarif-path-prefix`` once before candidate mapping.

    Distinguishes:
    - ``None`` (omitted): accepted; no additional path component.
    - ``""`` (explicit empty): rejected.
    - otherwise: must be a safe relative path (see ``normalize_relative_path``).

    Encoded traversal-like sequences (e.g. ``%2e%2e``) are rejected. Filenames
    that are otherwise legal but contain such encodings are intentionally
    unsupported by this path-safety policy. Repeated separators and trailing
    separators are normalized away when the remaining segments are safe;
    literal backslashes are treated as separators and normalized to POSIX form.
    Ambiguous identities that cannot be faithfully interpreted are rejected.
    """
    if path_prefix is None:
        return
    if path_prefix == "":
        raise SarifExportError("path_prefix_empty")
    normalize_relative_path(path_prefix, field="path_prefix")


def apply_path_prefix(candidate_file: str, path_prefix: str | None) -> str:
    """Join an optional repository-relative scan-root prefix with a candidate file."""
    validate_path_prefix(path_prefix)
    rel = normalize_relative_path(candidate_file, field="candidate_file")
    if path_prefix is None:
        return rel
    prefix = normalize_relative_path(path_prefix, field="path_prefix")
    return f"{prefix}/{rel}"


def encode_artifact_uri(relative_path: str) -> str:
    """Percent-encode a relative path as a SARIF artifact URI (not a file URI).

    Encodes each path segment with ``urllib.parse.quote`` so spaces, non-ASCII
    characters, percent signs, and URI-reserved characters round-trip without
    becoming absolute or introducing ``..`` semantics.
    """
    normalized = normalize_relative_path(relative_path, field="artifact URI path")
    encoded_segments = [
        quote(segment, safe="", encoding="utf-8", errors="strict")
        for segment in normalized.split("/")
    ]
    uri = "/".join(encoded_segments)
    # Round-trip check: decoding must restore the normalized relative path.
    decoded = "/".join(unquote(part) for part in uri.split("/"))
    if decoded != normalized:
        raise SarifExportError("artifact URI failed decode round-trip")
    if decoded.startswith("/") or _DRIVE_RE.match(decoded) or ".." in decoded.split("/"):
        raise SarifExportError("artifact URI decoded to an unsafe path")
    return uri


def map_candidate_uri(candidate_file: str, path_prefix: str | None) -> str:
    """Return the SARIF artifact URI for a candidate file and optional prefix."""
    return encode_artifact_uri(apply_path_prefix(candidate_file, path_prefix))
