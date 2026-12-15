# Copyright (c) 2026 Y2038.com LLC
# SPDX-License-Identifier: Apache-2.0

"""Errors for strict SARIF export."""

from __future__ import annotations


class SarifExportError(ValueError):
    """Raised when a canonical report cannot be exported as SARIF faithfully."""
