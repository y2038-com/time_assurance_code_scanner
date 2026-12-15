# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""SARIF 2.1.0 export derived from canonical TACS schema 1.3 reports."""

from __future__ import annotations

from report_renderer.sarif.convert import convert_scan_results_to_sarif
from report_renderer.sarif.errors import SarifExportError
from report_renderer.sarif.publish import write_sarif_document

__all__ = [
    "SarifExportError",
    "convert_scan_results_to_sarif",
    "write_sarif_document",
]
