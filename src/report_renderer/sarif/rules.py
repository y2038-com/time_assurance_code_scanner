# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""SARIF reportingDescriptor construction from canonical candidates."""

from __future__ import annotations

from typing import Any

from report_renderer.sarif.errors import SarifExportError
from report_renderer.sarif.safety import LIMIT_RULE_ID, LIMIT_RULE_NAME, fail
from tacs.core.schema import DISCOVERY_METHODS, CandidateEvidence

SYNTHETIC_RULE_PREFIX = "TACS-DISC-"
CATALOG_RULE_PREFIX = "TACS-RULE-"

_REVIEW_HELP = (
    "Findings are candidates for human review, not confirmed defects. "
    "A clean scan does not establish that the code is free of time rollover risks. "
    "Catalog or discovery risk is not a confirmed vulnerability severity."
)

_DISCOVERY_SHORT: dict[str, str] = {
    "catalog_symbol_match": "Catalog symbol match without a catalog rule id",
    "time_t_cast": "Narrowing or suspicious cast involving time values",
    "define_scanner": "Preprocessor define related to time representation",
    "arithmetic_scanner": "Arithmetic on time-related values",
    "io_boundary": "I/O boundary involving time-bearing data",
    "migration": "Migration-related time representation candidate",
    "direct_callee_time_propagation": "Direct-callee time-argument propagation",
    "unknown": "Deterministic candidate with undocumented discovery method",
}


def synthetic_rule_id(discovery_method: str) -> str:
    """Stable synthetic rule id for candidates lacking a catalog rule_id."""
    if discovery_method not in DISCOVERY_METHODS:
        raise SarifExportError(
            f"unsupported discovery_method for synthetic rule: {discovery_method!r}"
        )
    return f"{SYNTHETIC_RULE_PREFIX}{discovery_method}"


def resolve_rule_id(candidate: CandidateEvidence) -> str:
    """Prefer the canonical catalog rule_id; otherwise a synthetic discovery id."""
    rule_id = candidate.rule_id
    if rule_id is not None and rule_id != "":
        if not isinstance(rule_id, str):
            fail("rule_id_type")
        if len(rule_id) > LIMIT_RULE_ID:
            fail("rule_id_length")
        if rule_id.startswith(SYNTHETIC_RULE_PREFIX):
            fail("synthetic_namespace_collision")
        return rule_id
    method = candidate.discovery_method
    if method not in DISCOVERY_METHODS:
        fail("discovery_method_unsupported")
    return synthetic_rule_id(method)


def _descriptor_for_rule_id(rule_id: str, discovery_method: str | None) -> dict[str, Any]:
    if len(rule_id) > LIMIT_RULE_ID:
        fail("rule_id_length")
    if rule_id.startswith(CATALOG_RULE_PREFIX):
        short = f"TACS catalog rule {rule_id}"
        full = (
            f"Deterministic TACS catalog rule {rule_id}. "
            "Matched symbols and per-candidate risk appear on each result."
        )
        name = rule_id
        tags = ["time-assurance", "review-candidate", "catalog-rule"]
    elif rule_id.startswith(SYNTHETIC_RULE_PREFIX):
        method = rule_id[len(SYNTHETIC_RULE_PREFIX) :]
        short = _DISCOVERY_SHORT.get(method, f"TACS discovery method {method}")
        full = (
            f"Synthetic SARIF rule for TACS discovery method {method!r}. "
            "This is not a TACS-RULE-NNNN catalog identifier."
        )
        name = f"discovery:{method}"
        tags = ["time-assurance", "review-candidate", "discovery-rule", method]
    else:
        short = f"TACS rule {rule_id}"
        full = (
            f"External or custom TACS rule identifier {rule_id}. "
            "Per-candidate risk and symbols appear on each result."
        )
        name = rule_id
        tags = ["time-assurance", "review-candidate", "external-rule"]

    # Identity-bearing rule id/name must not be silently truncated.
    if len(name) > LIMIT_RULE_NAME:
        fail("rule_name_length")

    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": short if len(short) <= 1024 else short[:1021] + "..."},
        "fullDescription": {"text": full if len(full) <= 2048 else full[:2045] + "..."},
        "defaultConfiguration": {"level": "note"},
        "help": {"text": _REVIEW_HELP, "markdown": _REVIEW_HELP},
        "properties": {
            "tags": tags,
            "problem": {"severity": "recommendation"},
        },
    }


def build_rule_descriptors(candidates: list[CandidateEvidence]) -> list[dict[str, Any]]:
    """Build unique rule descriptors referenced by the exported results."""
    ordered_ids: list[str] = []
    seen: set[str] = set()
    method_by_id: dict[str, str] = {}
    for candidate in candidates:
        rule_id = resolve_rule_id(candidate)
        method_by_id.setdefault(rule_id, candidate.discovery_method)
        if rule_id not in seen:
            seen.add(rule_id)
            ordered_ids.append(rule_id)
    ordered_ids.sort()
    return [
        _descriptor_for_rule_id(rule_id, method_by_id.get(rule_id))
        for rule_id in ordered_ids
    ]
