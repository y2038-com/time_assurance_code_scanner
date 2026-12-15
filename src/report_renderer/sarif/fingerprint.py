# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Deterministic TACS-specific SARIF partial fingerprints.

Algorithm (``tacs/v1``)
-----------------------
The fingerprint is the lowercase hex SHA-256 digest of the UTF-8 encoding of a
JSON array preimage. The array has exactly seven elements, in this order:

1. fingerprint version token (``"tacs/v1"``)
2. exported relative artifact URI (as emitted in SARIF)
3. SARIF rule id (catalog or synthetic)
4. discovery method
5. matched symbol
6. 1-based source line (JSON number)
7. canonical ``candidate_id``

Serialization conventions:

- ``json.dumps(array, ensure_ascii=False, separators=(",", ":"), allow_nan=False)``
- No spaces between tokens; Unicode code points are emitted as UTF-8 in the
  digest input (``ensure_ascii=False``), so escapes are not introduced for
  non-ASCII characters that JSON can represent directly.
- The line element is a JSON number, never a string, so delimiter or type
  ambiguity cannot equate distinct field sequences.

Identity semantics:

- Identical inputs produce identical fingerprints.
- Candidate ordering does not affect an individual fingerprint.
- Assessment content is not part of the preimage.
- Absolute historical checkout paths, timestamps, and run identifiers are
  excluded.
- Including the source line means fingerprints change when unrelated edits
  shift the candidate line.
- ``primaryLocationLineHash`` is never emitted.
"""

from __future__ import annotations

import hashlib
import json

# Versioned fingerprint namespace. GitHub code scanning currently documents use
# of ``primaryLocationLineHash`` only; this property is a TACS identity aid and
# is not claimed to drive GitHub alert deduplication.
FINGERPRINT_VERSION = "tacs/v1"
FINGERPRINT_PROPERTY = FINGERPRINT_VERSION


def build_tacs_partial_fingerprint(
    *,
    artifact_uri: str,
    rule_id: str,
    discovery_method: str,
    symbol: str,
    line: int,
    candidate_id: str,
) -> str:
    """Return a hex SHA-256 digest for the versioned TACS fingerprint payload."""
    if not isinstance(line, int) or isinstance(line, bool):
        raise TypeError("fingerprint line must be an exact int")
    preimage = [
        FINGERPRINT_VERSION,
        artifact_uri,
        rule_id,
        discovery_method,
        symbol,
        line,
        candidate_id,
    ]
    payload = json.dumps(
        preimage,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
